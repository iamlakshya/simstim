package engine

import "github.com/iamlakshya/simstim/internal/screen"

func (e *Engine) renderPlainScreen(data []byte, cols, rows int) []string {
	if e.renderScreen != nil {
		return e.renderScreen(data, cols, rows)
	}
	return screen.RenderPlain(data, cols, rows)
}
