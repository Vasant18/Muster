package cloud

// Replaced by the kubernetes reader.
func (r *reader) readKubernetes() error {
	return &RefusedError{Code: CodeSet, Reason: "kubernetes inventories are not read by this build"}
}
