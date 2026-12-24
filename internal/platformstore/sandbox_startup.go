package platformstore

import (
	"context"
	"time"
)

func (s *Store) ReconcileSandboxRunStates(ctx context.Context) error {
	transaction, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer transaction.Rollback()
	if _, err := transaction.Exec(`
		UPDATE sandbox_analysis_runs
		SET status='error',
			error='orphaned by sandbox service restart',
			completed_at=?
		WHERE status IN ('queued','analyzing')`,
		time.Now().UTC(),
	); err != nil {
		return err
	}
	if _, err := transaction.Exec(`
		UPDATE sandbox_turns t SET run_id='', run_content_version=0, run_count=0
		WHERE t.run_id<>'' AND EXISTS (
			SELECT 1 FROM sandbox_analysis_runs r
			WHERE r.run_id=t.run_id AND r.status='error'
		)`); err != nil {
		return err
	}
	if _, err := transaction.Exec(`
		UPDATE sandbox_trigger_outbox
		SET status='pending',
			attempts=attempts+1,
			lease_owner='',
			lease_until=NULL,
			updated_at=?
		WHERE status='processing'
		  AND (lease_until IS NULL OR lease_until<?)`,
		time.Now().UTC(), time.Now().UTC(),
	); err != nil {
		return err
	}
	return transaction.Commit()
}
