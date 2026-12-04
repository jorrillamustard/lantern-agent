package agent

import (
	"context"
	"log/slog"
	"time"
)

// Local reset without a button (the Pi 4 has none): power the box off within
// ResetWindow of the agent starting, three times in a row. Each start counts;
// a start that lasts ResetWindow clears the count.
const (
	ResetBoots  = 3
	ResetWindow = 2 * time.Minute
)

// CountBoot counts this start and reports whether it completes the pattern,
// in which case the count is cleared and the reset epoch goes up. Run it
// before serving the socket, so the apps never see the old epoch after a reset.
func CountBoot(st *Store) (reset bool, err error) {
	err = st.Update(func(s *State) {
		s.Boots++
		if s.Boots >= ResetBoots {
			s.Boots = 0
			s.ResetEpoch++
			reset = true
		}
	})
	return reset, err
}

// SurviveBoot clears the count once this start has lasted ResetWindow, and
// keeps the uptime total for the factory window.
func SurviveBoot(ctx context.Context, st *Store, log *slog.Logger, window time.Duration) {
	select {
	case <-ctx.Done():
		return
	case <-time.After(window):
	}
	if err := st.Update(func(s *State) { s.Boots = 0 }); err != nil {
		log.Error("agent: couldn't save state", "err", err)
	}
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for st.Get().UptimeMin < FactoryWindowMin {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			_ = st.Update(func(s *State) { s.UptimeMin++ })
		}
	}
}
