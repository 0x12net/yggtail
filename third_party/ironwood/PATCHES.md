# Local Ironwood patch

The source snapshot is github.com/Arceliar/ironwood at `v0.0.0-20261023231900-0712eccbb962`. The root module selects this directory via a relative Go module replacement.

The peer actor owns the request timestamp. It publishes RTT in nanoseconds through an atomic integer for the debug API, clearing the sample when it sends the next request. The router receives its existing full-precision RTT and the debug API keeps its existing rounding. Local changes are confined to `network/peers.go` and `network/debug.go`.
