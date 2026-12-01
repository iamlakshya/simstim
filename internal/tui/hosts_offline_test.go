package tui

import (
	"context"
	"errors"
	"net"
	"testing"

	"github.com/iamlakshya/simstim/internal/client"
)

func TestOfflineClassifiesStructuredAndNetworkErrors(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want bool
	}{
		{
			name: "unreachable code with non-English text",
			err:  &client.UserError{Msg: "hote injoignable", Code: "unreachable"},
			want: true,
		},
		{
			name: "other structured code is not offline even with matching words",
			err:  &client.UserError{Msg: "helper timed out inside session", Code: "helper_old"},
			want: false,
		},
		{
			name: "typed net.OpError",
			err:  &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("connection refused")},
			want: true,
		},
		{
			name: "context deadline",
			err:  context.DeadlineExceeded,
			want: true,
		},
		{
			name: "closed connection",
			err:  client.ErrClosed,
			want: true,
		},
		{
			name: "uncoded legacy offline message",
			err:  &client.UserError{Msg: "cannot reach box: timed out"},
			want: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := offline(tc.err); got != tc.want {
				t.Fatalf("offline(%v) = %v, want %v", tc.err, got, tc.want)
			}
		})
	}
}
