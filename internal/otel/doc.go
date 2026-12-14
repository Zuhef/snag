// Package otel holds the OpenTelemetry pieces snag needs to export its
// own spans without the OpenTelemetry SDK: W3C traceparent parsing and
// formatting, the traceparent of a trailing sqlcommenter comment, random
// trace and span IDs, the span decision for a request (Start), the
// mapping of a published event to its span, an OTLP/HTTP binary protobuf
// encoder for trace export requests, and a decoder for the collector's
// response.
//
// Besides snag's rules and events packages (neither depends on it), it
// uses the standard library only, so the snag binary links no
// OpenTelemetry or gRPC module. modules/otlpcheck checks the encodings
// against the official generated types.
package otel
