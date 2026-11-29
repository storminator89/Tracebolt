package windowspackage

// TOKEN_ELEVATION is a single DWORD. Only a successful complete query can
// distinguish a limited token from an elevated one. Native errors stay private.
const tokenElevationBytes = 4

func checkedElevation(flag, size uint32, queryErr, closeErr error) error {
	if closeErr != nil {
		return failure("close-failed")
	}
	if queryErr != nil || size != tokenElevationBytes {
		return failure("elevation-unverified")
	}
	if flag == 0 {
		return failure("elevation-required")
	}
	return nil
}
