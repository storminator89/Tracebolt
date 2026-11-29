//go:build windows

package windowsupdates

import (
	"context"
	"errors"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"localrmm/internal/windowspatchcontext"
)

// VerifyForegroundAccount limits this source to an interactive, non-elevated
// account. The service keeps its independent high-integrity activation check.
func VerifyForegroundAccount() error {
	var thread windows.Token
	if e := windows.OpenThreadToken(windows.CurrentThread(), windows.TOKEN_QUERY, true, &thread); !errors.Is(e, windows.ERROR_NO_TOKEN) {
		if e == nil {
			_ = thread.Close()
		}
		return ErrDenied
	}
	var session uint32
	if windows.ProcessIdToSessionId(windows.GetCurrentProcessId(), &session) != nil || session == 0 {
		return ErrDenied
	}
	token := windows.GetCurrentProcessToken()
	user, e := token.GetTokenUser()
	if e != nil || user == nil || user.User.Sid == nil || user.User.Sid.IsWellKnown(windows.WinLocalSystemSid) || user.User.Sid.IsWellKnown(windows.WinLocalServiceSid) || user.User.Sid.IsWellKnown(windows.WinNetworkServiceSid) {
		return ErrDenied
	}
	const tokenIsAppContainer = 29 // TOKEN_INFORMATION_CLASS.TokenIsAppContainer
	for _, class := range []uint32{windows.TokenElevation, tokenIsAppContainer} {
		var value, length uint32
		if windows.GetTokenInformation(token, class, (*byte)(unsafe.Pointer(&value)), 4, &length) != nil || value != 0 || length != 4 {
			return ErrDenied
		}
	}
	groups, e := token.GetTokenGroups()
	if e != nil || groups == nil || groups.GroupCount > 256 {
		return ErrDenied
	}
	for _, group := range groups.AllGroups() {
		if group.Sid != nil && group.Sid.IsWellKnown(windows.WinInteractiveSid) && group.Attributes&windows.SE_GROUP_ENABLED != 0 && group.Attributes&windows.SE_GROUP_USE_FOR_DENY_ONLY == 0 {
			return nil
		}
	}
	return ErrDenied
}

func openForeground(ctx context.Context) (Source, error) {
	return openWUA(ctx, VerifyForegroundAccount)
}

func CaptureForegroundCache(ctx context.Context) (Cache, error) {
	cache, e := captureCache(ctx, openForeground)
	if e != nil {
		return Cache{}, e
	}
	if e = validateCache(cache); e != nil {
		return Cache{}, e
	}
	for ValidateCache(cache) != nil && len(cache.Rows) > 0 {
		cache.Rows = cache.Rows[:len(cache.Rows)-1]
		cache.Truncated = true
	}
	return cache, ValidateCache(cache)
}

func CaptureForegroundHistory(ctx context.Context, at time.Time) (windowspatchcontext.History, error) {
	return windowspatchcontext.CaptureHistory(ctx, at, func(ctx context.Context) (windowspatchcontext.Source, error) {
		return openPatch(ctx, openForeground)
	})
}
