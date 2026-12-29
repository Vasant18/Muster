package cloud

// Replaced by the gcp reader.
func (r *reader) readGCP() error {
	return &RefusedError{Code: CodeSet, Reason: "gcp inventories are not read by this build"}
}
