package lanclient

import "context"

// prefetchWindowsContext returns a job for one fresh capture. Check live
// authority on both sides of the provider read, including on provider failure.
// Only a successful, still-authorized read becomes the per-attempt cached
// collector used later during canonical frame assembly. Request construction
// stays inside the job, after the first authority check.
func prefetchWindowsContext[R, S any, C ~func(context.Context, R) (S, error)](collector *C, authorized func() bool, request func() R) func(context.Context) error {
	return func(ctx context.Context) error {
		if !authorized() {
			return ErrState
		}
		if *collector == nil {
			return ErrConfiguration
		}
		snapshot, err := (*collector)(ctx, request())
		if !authorized() {
			return ErrState
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err != nil {
			return ErrObservation
		}
		*collector = func(context.Context, R) (S, error) { return snapshot, nil }
		return nil
	}
}
