package main

// autoexclude_surge.go: wiring for abnormal learning-rate detection (F4). The
// latched fixed-window rate gate itself is autoexclude.SurgeDetector; this file
// owns the process-wide instance and the aggregate observability triple (log,
// audit, alert) emitted when a window crosses the threshold. Detection is
// node-local and volatile, exactly like the cache it watches.

import (
	"fmt"
	"time"

	"github.com/KidCarmi/Culvert/internal/autoexclude"
)

// autoExcludeSurge is the process-wide promotion-rate detector. Volatile and
// node-local (like the cache). Tests swap it via swapAutoExcludeSurge. Its
// Fired() count is exposed as culvert_decrypt_autoexclude_surge_total
// (metrics.go): a non-zero, rising value is the SOC's poisoning-campaign
// indicator.
var autoExcludeSurge = autoexclude.NewSurgeDetector(time.Now)

// maybeFireAutoExcludeSurge is called on every promotion (from recordAutoExclude).
// On a threshold crossing it emits the aggregate surge observability triple.
func maybeFireAutoExcludeSurge(scopeName string) {
	fire, count := autoExcludeSurge.ObservePromotion()
	if !fire {
		return
	}
	safeScope := auditSafe(scopeName)
	logger.Printf("SSL_AUTOEXCLUDE_SURGE %d exclusions learned within %s (last scope=%q) — possible decryption-exclusion poisoning; review the Decryption Exclusions panel",
		count, autoexclude.SurgeWindow, sanitizeLog(safeScope))
	auditAdd(AuditEntry{
		TS:     time.Now().UnixMilli(),
		Time:   time.Now().Format("2006-01-02 15:04:05"),
		Actor:  "system",
		Action: "decryption.autoexclude.surge",
		Object: fmt.Sprintf("%d-in-%s", count, autoexclude.SurgeWindow),
		Detail: fmt.Sprintf("abnormal learning rate: %d SSL-inspection exclusions promoted within %s — investigate for cache poisoning", count, autoexclude.SurgeWindow),
	})
	go fireAlert("decryption_autoexclude_surge", AlertPayload{
		Detail: fmt.Sprintf("Abnormal decryption-exclusion learning rate: %d hosts auto-excluded within %s — possible poisoning campaign", count, autoexclude.SurgeWindow),
		Source: "proxy",
	})
}
