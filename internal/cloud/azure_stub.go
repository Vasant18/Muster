package cloud

// Replaced by the azure reader.
func (r *reader) readAzure() error {
	return &RefusedError{Code: CodeSet, Reason: "azure inventories are not read by this build"}
}
