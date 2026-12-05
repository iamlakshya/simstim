package sdk_test

import (
	"context"
	"errors"
	"fmt"
	"io"

	"github.com/iamlakshya/simstim/sdk"
)

func ExampleOpen() {
	ctx := context.Background()
	cl, err := sdk.Open(ctx, sdk.Options{})
	if err != nil {
		panic(err)
	}
	defer func() { _ = cl.Close() }()

	ok, err := cl.HasMethod(ctx, "sessions.list")
	if err != nil || !ok {
		return
	}
	sessions, err := cl.ListSessions(ctx, sdk.ListSessionsOptions{})
	if err != nil {
		if re, ok := sdk.AsRPCError(err); ok {
			fmt.Println(re.ErrorCode(), re.TryHint())
		}
		return
	}
	for _, h := range sessions.Hosts {
		fmt.Println(h.Host, len(h.Sessions))
	}
}

func ExampleClient_WatchEvents() {
	ctx := context.Background()
	cl, err := sdk.Open(ctx, sdk.Options{})
	if err != nil {
		panic(err)
	}
	defer func() { _ = cl.Close() }()

	stream, err := cl.WatchEvents(ctx, sdk.WatchEventsOptions{})
	if err != nil {
		return
	}
	defer func() { _ = stream.Close(context.Background()) }()

	for {
		ev, err := stream.Next(ctx)
		if errors.Is(err, io.EOF) {
			return
		}
		if err != nil {
			return
		}
		fmt.Println(ev.Host, ev.Session, ev.Event, ev.State)
	}
}
