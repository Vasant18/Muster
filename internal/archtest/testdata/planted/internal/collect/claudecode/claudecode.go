package claudecode

type Collector struct{}

func (Collector) Collect() (int, error) { return 0, nil }
