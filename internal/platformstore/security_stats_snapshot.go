package platformstore

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"log"
	"time"
)

const (
	securityStatsScope          = "security-dashboard"
	securityStatsPayloadVersion = 3
	statsMinInterval            = 10 * time.Second
	statsReconcileInterval      = 60 * time.Second
	statsStaleFallbackThreshold = 3 * time.Second
)

// SecurityStatsPayload is the durable dashboard aggregate. It is derived from
// detail rows but is served directly so high-cardinality counts and category
// expansion are not repeated for every console poll.
type SecurityStatsPayload struct {
	Version    int                         `json:"version"`
	Stats      SecurityAuditStats          `json:"stats"`
	Categories []SecurityAuditCategoryStat `json:"categories"`
	Terminals  []SecurityAuditTerminalStat `json:"terminals"`
	Analytics  SecurityAuditAnalytics      `json:"analytics"`
}

type SecurityStatsSnapshot struct {
	Revision   int64
	ComputedAt time.Time
	SecurityStatsPayload
}

type SecurityAuditViews struct {
	Stats      SecurityAuditStats
	Categories []SecurityAuditCategoryStat
	Terminals  []SecurityAuditTerminalStat
	Analytics  SecurityAuditAnalytics
}

func (s *Store) SecurityAuditViews(
	filter SecurityAuditFilter,
	since time.Time,
	bucketSize time.Duration,
) (SecurityAuditViews, error) {
	if securityDashboardUnfiltered(filter) && !since.IsZero() {
		snapshot, found, err := s.loadSecurityStatsSnapshot()
		if err != nil {
			return SecurityAuditViews{}, err
		}
		// Request paths only read the durable aggregate. The background
		// reconciler refreshes changed revisions on its own cadence, so a burst
		// of audit writes can never make an interactive statistics request scan
		// the audit ledger.
		if found && snapshot.Version == securityStatsPayloadVersion {
			return SecurityAuditViews{
				Stats: snapshot.Stats, Categories: snapshot.Categories,
				Terminals: snapshot.Terminals, Analytics: snapshot.Analytics,
			}, nil
		}
		refreshed, err := s.refreshSecurityStatsSnapshot()
		if err == nil {
			return SecurityAuditViews{
				Stats: refreshed.Stats, Categories: refreshed.Categories,
				Terminals: refreshed.Terminals, Analytics: refreshed.Analytics,
			}, nil
		}
		if found {
			// A transient aggregate failure must not blank the dashboard; the
			// reconciler retries while readers keep the last complete snapshot.
			log.Printf("refresh security statistics snapshot: %v", err)
			return SecurityAuditViews{
				Stats: snapshot.Stats, Categories: snapshot.Categories,
				Terminals: snapshot.Terminals, Analytics: snapshot.Analytics,
			}, nil
		}
		return SecurityAuditViews{}, err
	}
	var views SecurityAuditViews
	var err error
	if views.Stats, err = s.SecurityAuditStats(filter); err != nil {
		return SecurityAuditViews{}, err
	}
	if views.Categories, err = s.SecurityAuditCategoryStats(filter); err != nil {
		return SecurityAuditViews{}, err
	}
	if views.Terminals, err = s.SecurityAuditTerminalStats(filter); err != nil {
		return SecurityAuditViews{}, err
	}
	if views.Analytics, err = s.SecurityAuditAnalytics(filter, since, bucketSize); err != nil {
		return SecurityAuditViews{}, err
	}
	return views, nil
}

func securityDashboardUnfiltered(filter SecurityAuditFilter) bool {
	return filter.Query == "" && filter.Risk == "" && filter.Terminal == "" &&
		filter.Action == "" && filter.Direction == "" && filter.Agent == "" &&
		filter.Asset == "" && filter.SessionID == "" && !filter.ActionableOnly &&
		filter.DateFrom.IsZero() && filter.DateTo.IsZero()
}

func snapshotFresh(snapshot SecurityStatsSnapshot, now time.Time) bool {
	if snapshot.ComputedAt.IsZero() {
		return false
	}
	age := now.Sub(snapshot.ComputedAt)
	if age < 0 {
		age = 0
	}
	if age < statsStaleFallbackThreshold {
		return true
	}
	return false
}

func (s *Store) loadSecurityStatsSnapshot() (SecurityStatsSnapshot, bool, error) {
	stored, found, err := s.LoadStatSnapshot(securityStatsScope)
	if err != nil || !found {
		return SecurityStatsSnapshot{}, found, err
	}
	var payload SecurityStatsPayload
	if err := json.Unmarshal(stored.Payload, &payload); err != nil {
		return SecurityStatsSnapshot{}, false, err
	}
	snapshot := SecurityStatsSnapshot{
		Revision: stored.Revision, ComputedAt: stored.ComputedAt,
		SecurityStatsPayload: payload,
	}
	return snapshot, true, nil
}

func (s *Store) SecurityStatsSnapshot() (SecurityStatsSnapshot, bool, error) {
	if s == nil || s.db == nil {
		return SecurityStatsSnapshot{}, false, errors.New("platform store is closed")
	}
	return s.loadSecurityStatsSnapshot()
}

func (s *Store) refreshSecurityStatsSnapshot() (SecurityStatsSnapshot, error) {
	s.statsMu.Lock()
	defer s.statsMu.Unlock()
	return s.refreshSecurityStatsSnapshotLocked(false)
}

func (s *Store) forceRefreshSecurityStatsSnapshot() (SecurityStatsSnapshot, error) {
	s.statsMu.Lock()
	defer s.statsMu.Unlock()
	return s.refreshSecurityStatsSnapshotLocked(true)
}

func (s *Store) refreshSecurityStatsSnapshotLocked(force bool) (SecurityStatsSnapshot, error) {
	if s == nil || s.db == nil {
		return SecurityStatsSnapshot{}, errors.New("platform store is closed")
	}
	revision, err := s.SecurityStatsRevision()
	if err != nil {
		return SecurityStatsSnapshot{}, err
	}
	if !force {
		if meta, found, err := s.StatSnapshotMeta(securityStatsScope); err == nil && found && meta.Revision == revision {
			if snapshot, found, err := s.loadSecurityStatsSnapshot(); err == nil && found {
				if snapshot.Version == securityStatsPayloadVersion {
					return snapshot, nil
				}
			}
		}
	}
	now := time.Now().UTC()
	stats, err := s.SecurityAuditStats(SecurityAuditFilter{})
	if err != nil {
		return SecurityStatsSnapshot{}, err
	}
	categories, err := s.SecurityAuditCategoryStats(SecurityAuditFilter{})
	if err != nil {
		return SecurityStatsSnapshot{}, err
	}
	terminals, err := s.SecurityAuditTerminalStats(SecurityAuditFilter{})
	if err != nil {
		return SecurityStatsSnapshot{}, err
	}
	analytics, err := s.SecurityAuditAnalytics(
		SecurityAuditFilter{}, now.Add(-24*time.Hour).Truncate(time.Hour), time.Hour,
	)
	if err != nil {
		return SecurityStatsSnapshot{}, err
	}
	payload := SecurityStatsPayload{
		Version: securityStatsPayloadVersion,
		Stats:   stats, Categories: categories, Terminals: terminals, Analytics: analytics,
	}
	if err := s.SaveStatSnapshot(securityStatsScope, revision, payload); err != nil {
		return SecurityStatsSnapshot{}, err
	}
	return SecurityStatsSnapshot{
		Revision: revision, ComputedAt: now, SecurityStatsPayload: payload,
	}, nil
}

// WarmSecurityStatsSnapshot populates the durable aggregate at startup so the
// first console poll does not pay for a full historical scan.
func (s *Store) WarmSecurityStatsSnapshot() error {
	if s == nil {
		return nil
	}
	_, err := s.forceRefreshSecurityStatsSnapshot()
	return err
}

func (s *Store) SecurityStatsRevision() (int64, error) {
	if s == nil || s.db == nil {
		return 0, errors.New("platform store is closed")
	}
	var revision int64
	err := s.db.QueryRow(
		`SELECT revision FROM gateway_stat_revisions WHERE scope=?`,
		securityStatsScope,
	).Scan(&revision)
	if err != nil {
		// The first process may start before any audit write created the row.
		if isNoRows(err) {
			return 0, nil
		}
		return 0, err
	}
	return revision, nil
}

func isNoRows(err error) bool {
	return errors.Is(err, sql.ErrNoRows)
}

func bumpStatRevision(transaction *platformTx, scope string) error {
	_, err := transaction.Exec(
		`INSERT INTO gateway_stat_revisions(scope, revision) VALUES(?, 1)
		 ON CONFLICT(scope) DO UPDATE SET revision=gateway_stat_revisions.revision+1`,
		scope,
	)
	return err
}

// RunSecurityStatsReconciler maintains the dashboard snapshot outside request
// handling. It reacts to write revisions and periodically performs a full
// aggregate reconciliation. The interval backs off when a full aggregate is
// expensive, which prevents the statistics job itself from saturating PG.
func (s *Store) RunSecurityStatsReconciler(ctx context.Context, wake <-chan struct{}) {
	if s == nil {
		return
	}
	lastAttempt := time.Now().UTC()
	nextFull := lastAttempt.Add(statsReconcileInterval)
	for {
		wait := statsMinInterval - time.Since(lastAttempt)
		if wait < 50*time.Millisecond {
			wait = 50 * time.Millisecond
		}
		if untilFull := time.Until(nextFull); untilFull > 0 && untilFull < wait {
			wait = untilFull
		}
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			if !timer.Stop() {
				<-timer.C
			}
			return
		case <-wake:
			if !timer.Stop() {
				<-timer.C
			}
		case <-timer.C:
		}
		now := time.Now()
		if now.Sub(lastAttempt) < statsMinInterval {
			continue
		}
		meta, found, err := s.StatSnapshotMeta(securityStatsScope)
		if err != nil {
			log.Printf("load security statistics snapshot metadata: %v", err)
			continue
		}
		revision, err := s.SecurityStatsRevision()
		if err != nil {
			log.Printf("read security statistics revision: %v", err)
			continue
		}
		dirty := !found || meta.Revision != revision
		periodic := !now.Before(nextFull)
		if !dirty && !periodic {
			continue
		}
		lastAttempt = now
		refresh := s.refreshSecurityStatsSnapshot
		if periodic {
			refresh = s.forceRefreshSecurityStatsSnapshot
		}
		if _, err := refresh(); err != nil {
			log.Printf("reconcile security statistics snapshot: %v", err)
			continue
		}
		nextFull = time.Now().UTC().Add(statsReconcileInterval)
	}
}
