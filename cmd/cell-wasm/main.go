//go:build js && wasm

// cell-wasm exposes internal/cell to JavaScript. Build:
//
//	GOOS=js GOARCH=wasm go build -trimpath -ldflags="-s -w" -o site/engine/cell.wasm ./cmd/cell-wasm
package main

import (
	"encoding/json"
	"os"
	"syscall/js"

	"github.com/battlettt/cagemcp/internal/cell"
)

func main() {
	// ExpandHome in the policy reads $HOME; give it the cell's pretend host.
	_ = os.Setenv("HOME", cell.Home)
	s := cell.New()

	ret := func(v any) any {
		b, _ := json.Marshal(v)
		return string(b)
	}
	api := map[string]any{
		"reset":  js.FuncOf(func(this js.Value, a []js.Value) any { s = cell.New(); return ret(s.Policy) }),
		"agent":  js.FuncOf(func(this js.Value, a []js.Value) any { return ret(s.FromAgent(a[0].String())) }),
		"server": js.FuncOf(func(this js.Value, a []js.Value) any { return ret(s.FromServer(a[0].String())) }),
		"events": js.FuncOf(func(this js.Value, a []js.Value) any { return ret(s.Events()) }),
		"verify": js.FuncOf(func(this js.Value, a []js.Value) any { return ret(cell.Verify(a[0].String(), a[1].String())) }),
		"reseal": js.FuncOf(func(this js.Value, a []js.Value) any {
			out, err := cell.Reseal(a[0].String(), a[1].Int())
			if err != nil {
				return ret(map[string]string{"error": err.Error()})
			}
			return out
		}),
		"policy": js.FuncOf(func(this js.Value, a []js.Value) any { return ret(s.Policy) }),
	}
	js.Global().Set("cageCell", js.ValueOf(api))
	js.Global().Call("cageCellReady")
	select {}
}
