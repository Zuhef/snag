// Command upstream is the upstream server of the integration tests: HTTP
// on :8080 answers every request with Body, and :9090 echoes TCP.
package main

import (
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
)

// Body is what every HTTP request gets.
const Body = "hello from upstream\n"

func main() {
	web, err := net.Listen("tcp", ":8080")
	if err != nil {
		log.Fatal(err)
	}
	echo, err := net.Listen("tcp", ":9090")
	if err != nil {
		log.Fatal(err)
	}
	go func() {
		for {
			c, err := echo.Accept()
			if err != nil {
				log.Fatal(err)
			}
			go func() {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}()
		}
	}()
	fmt.Println("listening")
	log.Fatal(http.Serve(web, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, Body)
	})))
}
