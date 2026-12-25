package model

import _ "example.com/planted/internal/catalog"

type Text struct{ s string }

func (t Text) Raw() string { return t.s }
