package proxy

import "sync/atomic"

var (
	connIDs atomic.Uint64
	reqIDs  atomic.Uint64
)

// NextConnID returns a new connection ID, unique across the process and
// never 0. Every proxy of every Manager draws from the same counter.
func NextConnID() uint64 { return connIDs.Add(1) }

// NextReqID returns a new request ID, unique across the process and never
// 0. It is the adapter.Env.NextReqID of every proxy.
func NextReqID() uint64 { return reqIDs.Add(1) }
