package bundle

import json1 "encoding/json"

func jsonUnmarshalV1(b []byte, v any) error { return json1.Unmarshal(b, v) }

func jsonMarshalV1(v any) []byte { b, _ := json1.Marshal(v); return b }
