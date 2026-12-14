module github.com/zuhef/snag/modules/otlpcheck

go 1.27

toolchain go1.27.5

require (
	go.opentelemetry.io/proto/otlp v1.11.0
	google.golang.org/protobuf v1.36.12
)

require (
	github.com/grpc-ecosystem/grpc-gateway/v2 v2.29.0 // indirect
	golang.org/x/net v0.64.0 // indirect; pinned for GO-2026-6603, GO-2026-6610, GO-2026-6611, GO-2026-6612, GO-2026-6617, GO-2026-6860, GO-2026-6866, GO-2026-7051, GO-2026-7052
	golang.org/x/sys v0.50.0 // indirect
	golang.org/x/text v0.44.0 // indirect; pinned for GO-2026-6629
	google.golang.org/genproto/googleapis/api v0.0.0-20260817212433-ac3dfec99bb1 // indirect
	google.golang.org/genproto/googleapis/rpc v0.0.0-20260817212433-ac3dfec99bb1 // indirect
	google.golang.org/grpc v1.85.0 // indirect; pinned for GO-2026-6348, GO-2026-6441, GO-2026-6443
)
