package cproxy

import "net/http"

type defaultFilter struct{}

func newFilter() *defaultFilter { return &defaultFilter{} }

func (f *defaultFilter) IsAuthorized(http.ResponseWriter, *http.Request) bool { return true }
