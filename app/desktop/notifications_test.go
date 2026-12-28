//go:build desktop

package main

import (
	"fmt"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/ashrexon/parakh/internal/appcore"
	"github.com/ashrexon/parakh/internal/scan"
)

func TestNotificationResultCacheIsBoundedAndRetrievable(t *testing.T) {
	cache := newNotificationCache()
	for index := 0; index <= maxPendingNotifications; index++ {
		cache.Store(fmt.Sprint(index), appcore.CheckResponse{Result: scan.Result{FileName: fmt.Sprint(index)}})
	}
	if _, ok := cache.Take("0"); ok {
		t.Fatal("oldest pending notification result was not evicted")
	}
	response, ok := cache.Take(fmt.Sprint(maxPendingNotifications))
	if !ok || response.Result.FileName != fmt.Sprint(maxPendingNotifications) {
		t.Fatalf("latest notification result = %#v, present=%v", response, ok)
	}
}

func TestNotificationFilenameIsBoundedAndControlFree(t *testing.T) {
	got := notificationFilename("invoice\n" + strings.Repeat("क", 200))
	if strings.ContainsAny(got, "\r\n\t") {
		t.Fatalf("notification filename contains a control character: %q", got)
	}
	if count := utf8.RuneCountInString(got); count != 140 || !strings.HasSuffix(got, "...") {
		t.Fatalf("notification filename length=%d, suffix=%q; want 140 runes and ellipsis", count, got[len(got)-3:])
	}
}
