package watch

import "errors"

// lockName is the lock file in the tenant's watch folder.
const lockName = "lock"

// ErrBusy is returned when another run of the tenant holds the lock.
var ErrBusy = errors.New("watch: another run of this tenant is in progress")
