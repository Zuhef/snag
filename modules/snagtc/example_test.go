//go:build integration

package snagtc_test

import (
	"context"
	"fmt"
	"log"
	"time"

	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/network"
	"github.com/testcontainers/testcontainers-go/wait"
	"github.com/zuhef/snag/modules/snagtc"
	"github.com/zuhef/snag/pkg/client"
)

// Put snag between the code under test and Postgres, both on one Docker
// network, and make every statement fail with deadlock_detected for a
// minute. In a test, register testcontainers.CleanupContainer instead of
// the deferred calls and use client.MustFault.
func ExampleRun() {
	ctx := context.Background()
	nw, err := network.New(ctx)
	if err != nil {
		log.Fatal(err)
	}
	defer nw.Remove(ctx)

	pg, err := testcontainers.Run(ctx, "postgres:17-alpine",
		testcontainers.WithEnv(map[string]string{"POSTGRES_PASSWORD": "example"}),
		network.WithNetwork([]string{"db"}, nw),
		testcontainers.WithWaitStrategy(wait.ForLog("database system is ready to accept connections").WithOccurrence(2)))
	defer testcontainers.TerminateContainer(pg)
	if err != nil {
		log.Fatal(err)
	}

	sn, err := snagtc.Run(ctx, "snag:test", // built with "docker build -t snag:test ."
		snagtc.WithConfigYAML([]byte(`
version: 1
seed: 7
proxies:
  - name: pg
    protocol: pg
    listen: 0.0.0.0:15432
    upstream: db:5432
    allow_remote: true
`)),
		network.WithNetwork([]string{"snag"}, nw),
	)
	defer testcontainers.TerminateContainer(sn)
	if err != nil {
		log.Fatal(err)
	}

	remove, err := client.WithFault(ctx, sn.Client(), client.Rule{
		Name: "deadlock", Proxy: "pg",
		TTL:     client.TTL(time.Minute),
		Actions: []client.Action{{PGError: &client.PGErrorAction{Preset: "deadlock_detected"}}},
	})
	if err != nil {
		log.Fatal(err)
	}
	defer remove()

	ep, err := sn.ProxyEndpoint("pg") // e.g. 127.0.0.1:32771
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println("connect the code under test to", ep)
}
