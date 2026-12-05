package term

// Catchup follows a client's place in a session's output, so that frames from
// a replay, a snapshot or a reconnect reach the terminal once and in order,
// and so that replayed history carries no query the terminal would answer.
type Catchup struct {
	// Offset is the offset after the last byte the terminal shows.
	Offset int64
	// Live is where replayed history ends and live output begins.
	Live int64
	san  Sanitizer
}

// Reset starts a fresh stream at offset from with replayed history ending at
// live, discarding any partial sequence buffered from an earlier stream.
func (c *Catchup) Reset(from, live int64) {
	c.Offset = from
	c.Live = live
	c.san = Sanitizer{}
}

// History marks replayed history up to live on the current stream, keeping any
// partial escape sequence already buffered at c.Offset across a reconnect.
func (c *Catchup) History(live int64) {
	c.Live = live
}

// Pending reports whether an incomplete history escape sequence is buffered in
// the replay sanitiser.
func (c *Catchup) Pending() bool { return c.san.Pending() }

// Feed takes an output frame that starts at offset off. It returns the bytes
// to write to the terminal, and the frame's new bytes as they came, for a mode
// tracker. Both are empty when the terminal already shows the whole frame.
func (c *Catchup) Feed(off int64, data []byte) (show, fresh []byte) {
	if off >= c.Offset && off >= c.Live && len(c.san.p.buf) == 0 && len(data) > 0 {
		c.Offset = off + int64(len(data))
		return data, data
	}
	return c.feedSlow(off, data)
}

func (c *Catchup) feedSlow(off int64, data []byte) (show, fresh []byte) {
	end := off + int64(len(data))
	if end <= c.Offset {
		return nil, nil
	}
	if off < c.Offset {
		data = data[c.Offset-off:]
		off = c.Offset
	}
	show = data
	if off < c.Live {
		n := min(c.Live-off, int64(len(data)))
		hist := c.san.Feed(data[:n])
		if off+n >= c.Live {
			hist = append(hist, c.san.Flush()...)
		}
		hist = append(hist, data[n:]...)
		show = hist
	} else if rem := c.san.Flush(); len(rem) > 0 {
		rem = append(rem, data...)
		show = rem
	}
	c.Offset = end
	return show, data
}
