//go:build !windows

package windowsaccess

func nativeDenied(error) bool { return false }
func deniedStatus(error) bool { return false }
