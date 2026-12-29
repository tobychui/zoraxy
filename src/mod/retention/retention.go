package retention

/*
	Data Retention

	Limits how long Zoraxy keeps the statistics and logs that might contain
	personal data, and how much detail of the client is recorded in them.
	The policy is stored as JSON file in the configuration folder
*/

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"imuslab.com/zoraxy/mod/info/logger"
	"imuslab.com/zoraxy/mod/statistic"
)

const (
	// MaxRetentionDays is the longest retention time that can be set, use 0 to keep the data forever
	MaxRetentionDays = 36500

	cleanupCheckInterval = time.Hour
)

// Policy is the data retention policy set by the operator
type Policy struct {
	Enabled                 bool   `json:"enabled"`                 // Nothing below has any effect if this is false
	StatisticsRetentionDays int    `json:"statisticsRetentionDays"` // Days to keep the daily statistics, including today. 0 = forever
	LogRetentionDays        int    `json:"logRetentionDays"`        // Days to keep log entries, including today. 0 = forever
	AnonymizeIP             bool   `json:"anonymizeIP"`             // Record only the network of client IPs in statistics and request logs
	StripRefererQuery       bool   `json:"stripRefererQuery"`       // Record referers without query string in statistics
	DisclaimerAccepted      bool   `json:"disclaimerAccepted"`      // The policy cannot be enabled before the disclaimer is accepted
	DisclaimerAcceptedAt    string `json:"disclaimerAcceptedAt"`    // RFC3339 time of the acceptance, set by the server
}

func (p *Policy) validate() error {
	for _, days := range []int{p.StatisticsRetentionDays, p.LogRetentionDays} {
		if days < 0 || days > MaxRetentionDays {
			return fmt.Errorf("retention time must be between 0 and %d days", MaxRetentionDays)
		}
	}
	if !p.Enabled {
		return nil
	}
	if !p.DisclaimerAccepted {
		return errors.New("the disclaimer must be accepted before the data retention policy can be enabled")
	}
	if p.StatisticsRetentionDays == 0 && p.LogRetentionDays == 0 && !p.AnonymizeIP && !p.StripRefererQuery {
		return errors.New("the policy has no effect, set a retention time or enable at least one of the privacy options")
	}
	return nil
}

type Options struct {
	ConfigFile string // Path of the JSON file that stores the policy
	Statistics *statistic.Collector
	Logger     *logger.Logger
}

// Manager stores the policy and applies it to the statistics and logs
type Manager struct {
	options  *Options
	policy   Policy
	policyMu sync.RWMutex

	lastCleanup   cleanupRun // Last completed cleanup, only used by the cleanup routine
	policyChanged chan struct{}
	stop          context.CancelFunc
	stopped       chan struct{}
}

// cleanupRun identifies a cleanup, there is nothing to do until any of these values change
type cleanupRun struct {
	today                   string
	statisticsRetentionDays int
	logRetentionDays        int
}

// NewManager loads the policy and starts to apply it
func NewManager(options *Options) *Manager {
	policy, err := loadPolicy(options.ConfigFile)
	if err != nil {
		options.Logger.PrintAndLog("retention", "Data retention policy is NOT active, unable to use "+options.ConfigFile, err)
		policy.Enabled = false
	}

	ctx, cancel := context.WithCancel(context.Background())
	m := &Manager{
		options:       options,
		policy:        policy,
		policyChanged: make(chan struct{}, 1),
		stop:          cancel,
		stopped:       make(chan struct{}),
	}
	m.applyPrivacyOptions(policy)
	go m.cleanupRoutine(ctx)
	return m
}

// Close stops the cleanup routine and waits until it no longer uses the database and log files
func (m *Manager) Close() {
	m.stop()
	<-m.stopped
}

// GetPolicy returns a copy of the current policy
func (m *Manager) GetPolicy() Policy {
	m.policyMu.RLock()
	defer m.policyMu.RUnlock()
	return m.policy
}

// SetPolicy validates, stores and applies a new policy. Expired data is removed in the background.
func (m *Manager) SetPolicy(policy Policy) error {
	m.policyMu.Lock()
	defer m.policyMu.Unlock()

	// The acceptance stays on record, also when the policy is turned off
	if m.policy.DisclaimerAccepted {
		policy.DisclaimerAccepted = true
		policy.DisclaimerAcceptedAt = m.policy.DisclaimerAcceptedAt
	} else if policy.DisclaimerAccepted {
		policy.DisclaimerAcceptedAt = time.Now().Format(time.RFC3339)
	} else {
		policy.DisclaimerAcceptedAt = ""
	}

	if err := policy.validate(); err != nil {
		return err
	}
	if err := savePolicy(m.options.ConfigFile, policy); err != nil {
		return fmt.Errorf("unable to save data retention policy: %w", err)
	}

	m.policy = policy
	m.applyPrivacyOptions(policy)
	select {
	case m.policyChanged <- struct{}{}:
	default:
		// The cleanup routine is already notified
	}
	return nil
}

func (m *Manager) applyPrivacyOptions(policy Policy) {
	anonymizeIP := policy.Enabled && policy.AnonymizeIP
	m.options.Statistics.SetPrivacyOptions(anonymizeIP, policy.Enabled && policy.StripRefererQuery)
	m.options.Logger.SetClientIPAnonymization(anonymizeIP)
}

// cleanupRoutine checks every hour instead of waiting for midnight, so that a
// day is not missed if the host was suspended or a cleanup failed
func (m *Manager) cleanupRoutine(ctx context.Context) {
	defer close(m.stopped)
	ticker := time.NewTicker(cleanupCheckInterval)
	defer ticker.Stop()

	for {
		m.cleanup(ctx, time.Now())
		select {
		case <-ticker.C:
		case <-m.policyChanged:
		case <-ctx.Done():
			return
		}
	}
}

// cleanup removes all expired data if this was not done yet for the current day and policy
func (m *Manager) cleanup(ctx context.Context, now time.Time) {
	policy := m.GetPolicy()
	if !policy.Enabled {
		return
	}

	run := cleanupRun{
		today:                   now.Format(time.DateOnly),
		statisticsRetentionDays: policy.StatisticsRetentionDays,
		logRetentionDays:        policy.LogRetentionDays,
	}
	if run == m.lastCleanup {
		return
	}

	completed := true
	if policy.StatisticsRetentionDays > 0 {
		firstDay := firstKeptDay(now, policy.StatisticsRetentionDays)
		removed, err := m.options.Statistics.DeleteSummariesBefore(ctx, firstDay)
		if removed > 0 {
			m.log(fmt.Sprintf("Removed %d daily statistics recorded before %s", removed, firstDay.Format(time.DateOnly)), nil)
		}
		if err != nil && ctx.Err() == nil {
			m.log("Failed to remove expired statistics, will retry later", err)
		}
		completed = completed && err == nil
	}

	if policy.LogRetentionDays > 0 {
		firstDay := firstKeptDay(now, policy.LogRetentionDays)
		removed, err := m.options.Logger.DeleteEntriesBefore(ctx, firstDay)
		if removed.RemovedFiles > 0 || removed.RemovedLines > 0 {
			m.log(fmt.Sprintf("Removed %d log files and %d log lines recorded before %s", removed.RemovedFiles, removed.RemovedLines, firstDay.Format(time.DateOnly)), nil)
		}
		if err != nil && ctx.Err() == nil {
			m.log("Failed to remove some of the expired log entries, will retry later", err)
		}
		completed = completed && err == nil
	}

	if completed {
		m.lastCleanup = run
	}
}

func (m *Manager) log(message string, err error) {
	m.options.Logger.PrintAndLog("retention", message, err)
}

// firstKeptDay returns the start of the oldest day that is kept. Today counts
// as one of the days, so no data gets older than the given number of days.
func firstKeptDay(now time.Time, days int) time.Time {
	return time.Date(now.Year(), now.Month(), now.Day()-(days-1), 0, 0, 0, 0, now.Location())
}

func loadPolicy(configFile string) (Policy, error) {
	policy := Policy{}
	content, err := os.ReadFile(configFile)
	if errors.Is(err, os.ErrNotExist) {
		return policy, nil
	}
	if err != nil {
		return policy, err
	}
	if err := json.Unmarshal(content, &policy); err != nil {
		return Policy{}, err
	}
	return policy, policy.validate()
}

func savePolicy(configFile string, policy Policy) error {
	content, err := json.MarshalIndent(policy, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(configFile), 0o755); err != nil {
		return err
	}

	// Replace the file in one step, a half written policy would be ignored on the next startup
	tmpFile := configFile + ".tmp"
	if err := os.WriteFile(tmpFile, content, 0o644); err != nil {
		return err
	}
	if err := os.Rename(tmpFile, configFile); err != nil {
		_ = os.Remove(tmpFile)
		return err
	}
	return nil
}
