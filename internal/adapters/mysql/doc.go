// Package mysql is snag's MySQL and MariaDB wire-protocol relay.
//
// # Framing
//
// Packets are framed by the relay, not decoded wholesale. A packet is a
// 3-byte little-endian length, a 1-byte sequence id and the payload; a
// payload of 0xFFFFFF bytes or more is split into fragments of exactly
// 0xFFFFFF bytes, ended by the first shorter fragment (possibly empty).
// Inside such a chain each sequence id must follow the previous one,
// modulo 256; anything else is a protocol violation. Memory grows with
// the bytes that actually arrive, never with a claimed length.
package mysql
