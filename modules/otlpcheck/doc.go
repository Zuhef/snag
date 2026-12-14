// Package otlpcheck checks snag's hand-written OTLP encoder against the
// official OpenTelemetry protobuf types. It holds tests only.
//
// It is a separate Go module so that go.opentelemetry.io/proto/otlp and
// google.golang.org/protobuf stay out of snag's own go.mod and binary. It
// does not import snag: the tests read the goldens that
// internal/otel's TestGoldens writes to internal/otel/testdata/otlp,
// decode each with the official types and compare every field with the
// golden's .expect.json. -goldens points them at another directory
// (absolute, since each command runs in its package's directory):
//
//	go -C internal/otel test -run TestGoldens -update -goldens "$DIR"
//	go -C modules/otlpcheck test -goldens "$DIR"
//
// # Licence
//
// go.opentelemetry.io/proto/otlp is under the Apache License 2.0 and
// google.golang.org/protobuf under a BSD-3-Clause licence. This module
// uses them unmodified, only in tests; snag itself never links them.
package otlpcheck
