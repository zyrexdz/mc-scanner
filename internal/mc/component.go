package mc

import (
	"math"
	"strconv"
	"strings"
)

var colorCodes = map[string]string{
	"black": "§0", "dark_blue": "§1", "dark_green": "§2", "dark_aqua": "§3",
	"dark_red": "§4", "dark_purple": "§5", "gold": "§6", "gray": "§7",
	"dark_gray": "§8", "blue": "§9", "green": "§a", "aqua": "§b",
	"red": "§c", "light_purple": "§d", "yellow": "§e", "white": "§f",
	"reset": "§r",
}

type style struct {
	color         string
	bold          bool
	italic        bool
	underlined    bool
	strikethrough bool
	obfuscated    bool
}

func applyStyle(parent style, node map[string]any) style {
	st := parent
	if c, ok := node["color"].(string); ok {
		c = strings.ToLower(strings.TrimSpace(c))
		if strings.HasPrefix(c, "#") && len(c) == 7 {
			st.color = strings.ToUpper(c)
		} else if _, known := colorCodes[c]; known {
			st.color = c
		}
	}
	if v, ok := node["bold"].(bool); ok {
		st.bold = v
	}
	if v, ok := node["italic"].(bool); ok {
		st.italic = v
	}
	if v, ok := node["underlined"].(bool); ok {
		st.underlined = v
	}
	if v, ok := node["strikethrough"].(bool); ok {
		st.strikethrough = v
	}
	if v, ok := node["obfuscated"].(bool); ok {
		st.obfuscated = v
	}
	return st
}

func emitColor(sb *strings.Builder, c string) {
	if c == "" {
		return
	}
	if strings.HasPrefix(c, "#") {
		sb.WriteString("{#")
		sb.WriteString(c[1:])
		sb.WriteString("}")
		return
	}
	if code, ok := colorCodes[c]; ok {
		sb.WriteString(code)
	}
}

func emitAllFlags(sb *strings.Builder, st style) {
	if st.obfuscated {
		sb.WriteString("§k")
	}
	if st.bold {
		sb.WriteString("§l")
	}
	if st.strikethrough {
		sb.WriteString("§m")
	}
	if st.underlined {
		sb.WriteString("§n")
	}
	if st.italic {
		sb.WriteString("§o")
	}
}

func transition(sb *strings.Builder, from, to style) {
	if from == to {
		return
	}
	colorChanged := to.color != from.color
	toNamed := to.color != "" && !strings.HasPrefix(to.color, "#")
	dropped := (from.bold && !to.bold) || (from.italic && !to.italic) ||
		(from.underlined && !to.underlined) || (from.strikethrough && !to.strikethrough) ||
		(from.obfuscated && !to.obfuscated)
	if colorChanged && toNamed {
		emitColor(sb, to.color)
		emitAllFlags(sb, to)
		return
	}
	if dropped || (from.color != "" && to.color == "") {
		sb.WriteString("§r")
		emitColor(sb, to.color)
		emitAllFlags(sb, to)
		return
	}
	if colorChanged {
		emitColor(sb, to.color)
		emitAllFlags(sb, to)
		return
	}
	if to.obfuscated && !from.obfuscated {
		sb.WriteString("§k")
	}
	if to.bold && !from.bold {
		sb.WriteString("§l")
	}
	if to.strikethrough && !from.strikethrough {
		sb.WriteString("§m")
	}
	if to.underlined && !from.underlined {
		sb.WriteString("§n")
	}
	if to.italic && !from.italic {
		sb.WriteString("§o")
	}
}

type renderer struct {
	sb  strings.Builder
	cur style
}

func (r *renderer) set(st style) {
	transition(&r.sb, r.cur, st)
	r.cur = st
}

func scalarText(v any) (string, bool) {
	switch t := v.(type) {
	case string:
		return t, true
	case float64:
		if t == math.Trunc(t) && math.Abs(t) < 1e15 {
			return strconv.FormatInt(int64(t), 10), true
		}
		return strconv.FormatFloat(t, 'f', -1, 64), true
	case int:
		return strconv.Itoa(t), true
	case int64:
		return strconv.FormatInt(t, 10), true
	case bool:
		if t {
			return "true", true
		}
		return "false", true
	}
	return "", false
}

func (r *renderer) node(msg any, parent style) {
	switch v := msg.(type) {
	case string:
		r.set(parent)
		r.sb.WriteString(v)
	case []any:
		for _, e := range v {
			r.node(e, parent)
		}
	case map[string]any:
		st := applyStyle(parent, v)
		r.set(st)
		if text, ok := scalarText(v["text"]); ok {
			r.sb.WriteString(text)
		} else if fb, ok := v["fallback"].(string); ok {
			r.sb.WriteString(fb)
		} else if tr, ok := v["translate"].(string); ok {
			r.sb.WriteString(tr)
		}
		if extra, ok := v["extra"].([]any); ok {
			for _, e := range extra {
				r.node(e, st)
			}
		}
	}
}

func ComponentText(msg any) string {
	var r renderer
	r.node(msg, style{})
	if r.cur != (style{}) {
		r.sb.WriteString("§r")
	}
	return r.sb.String()
}
