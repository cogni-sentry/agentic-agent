package securityaudit

import (
	"errors"
	"log"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
)

const (
	auditPersistBatchSize     = 32
	auditPersistBatchWindow   = 2 * time.Millisecond
	auditPersistQueueSize     = 4096
	auditPersistAckBufferSize = 1
	auditPersistAttempts      = 5
)

type auditPersistRequest struct {
	result AuditResult
	done   chan error
}

func (s *Service) startAuditPersister() {
	if s == nil {
		return
	}
	if _, ok := s.repo.(AuditBatchRepository); !ok {
		return
	}
	s.persistQueue = make(chan auditPersistRequest, auditPersistQueueSize)
	s.persistWG.Add(1)
	go s.runAuditPersister()
}

func (s *Service) stopAuditPersister() {
	if s == nil || s.persistQueue == nil {
		return
	}
	close(s.persistQueue)
	s.persistWG.Wait()
	s.persistQueue = nil
}

func (s *Service) runAuditPersister() {
	defer s.persistWG.Done()
	repo, ok := s.repo.(AuditBatchRepository)
	if !ok {
		return
	}
	for request := range s.persistQueue {
		requests := []auditPersistRequest{request}
		timer := time.NewTimer(auditPersistBatchWindow)
	collect:
		for len(requests) < auditPersistBatchSize {
			select {
			case next, open := <-s.persistQueue:
				if !open {
					if !timer.Stop() {
						<-timer.C
					}
					break collect
				}
				requests = append(requests, next)
			case <-timer.C:
				break collect
			}
		}
		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
		results := make([]AuditResult, 0, len(requests))
		for _, item := range requests {
			results = append(results, item.result)
		}
		err := persistAuditBatch(repo, results)
		if err != nil {
			log.Printf("persist security audit batch size=%d: %v", len(results), err)
		}
		for _, item := range requests {
			item.done <- err
		}
	}
}

func persistAuditBatch(repo AuditBatchRepository, results []AuditResult) error {
	var err error
	for attempt := 0; attempt < auditPersistAttempts; attempt++ {
		err = repo.SaveSecurityAudits(results)
		if err == nil || !retryableAuditPersistError(err) {
			return err
		}
		if attempt+1 < auditPersistAttempts {
			time.Sleep(time.Duration(100*(1<<attempt)) * time.Millisecond)
		}
	}
	return err
}

func retryableAuditPersistError(err error) bool {
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) {
		return false
	}
	switch pgErr.Code {
	case "40001", // serialization failure
		"40P01", // deadlock_detected
		"53200", // out_of_memory / out_of_shared_memory
		"53300", // too_many_connections
		"55P03": // lock_not_available
		return true
	default:
		return false
	}
}

func (s *Service) persistAuditResult(result AuditResult) error {
	if s == nil {
		return errors.New("security audit service is unavailable")
	}
	if s.persistQueue == nil {
		return s.repo.SaveSecurityAudit(result)
	}
	request := auditPersistRequest{
		result: result,
		done:   make(chan error, auditPersistAckBufferSize),
	}
	s.persistQueue <- request
	return <-request.done
}
