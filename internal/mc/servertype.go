package mc

import (
	"regexp"
	"strings"
)

type ServerType int

const (
	ServerJava ServerType = iota
	ServerNeoForge
	ServerLexForge
	ServerPaper
	ServerSpigot
	ServerBukkit
	ServerPurpur
	ServerFolia
	ServerPufferfish
	ServerVelocity
	ServerLeaves
	ServerWaterfall
	ServerBungeeCord
	ServerThermos
	ServerVanilla
	ServerFabric
	ServerQuilt
)

var softwareMatchers = []struct {
	term string
	typ  ServerType
}{
	{"neoforge", ServerNeoForge},
	{"lexforge", ServerLexForge},
	{"pufferfish", ServerPufferfish},
	{"purpur", ServerPurpur},
	{"folia", ServerFolia},
	{"velocity", ServerVelocity},
	{"leaves", ServerLeaves},
	{"waterfall", ServerWaterfall},
	{"bungeecord", ServerBungeeCord},
	{"thermos", ServerThermos},
	{"spigot", ServerSpigot},
	{"bukkit", ServerBukkit},
	{"paper", ServerPaper},
	{"fabric", ServerFabric},
	{"quilt", ServerQuilt},
	{"forge", ServerLexForge},
}

func (t ServerType) String() string {
	switch t {
	case ServerNeoForge:
		return "NeoForge"
	case ServerLexForge:
		return "LexForge"
	case ServerPaper:
		return "Paper"
	case ServerSpigot:
		return "Spigot"
	case ServerBukkit:
		return "Bukkit"
	case ServerPurpur:
		return "Purpur"
	case ServerFolia:
		return "Folia"
	case ServerPufferfish:
		return "Pufferfish"
	case ServerVelocity:
		return "Velocity"
	case ServerLeaves:
		return "Leaves"
	case ServerWaterfall:
		return "Waterfall"
	case ServerBungeeCord:
		return "BungeeCord"
	case ServerThermos:
		return "Thermos"
	case ServerVanilla:
		return "Vanilla"
	case ServerFabric:
		return "Fabric"
	case ServerQuilt:
		return "Quilt"
	default:
		return "Java"
	}
}

func ParseServerType(s string) (ServerType, bool) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "java":
		return ServerJava, true
	case "neoforge":
		return ServerNeoForge, true
	case "lexforge", "forge":
		return ServerLexForge, true
	case "paper":
		return ServerPaper, true
	case "spigot":
		return ServerSpigot, true
	case "bukkit", "craftbukkit":
		return ServerBukkit, true
	case "purpur":
		return ServerPurpur, true
	case "folia":
		return ServerFolia, true
	case "pufferfish":
		return ServerPufferfish, true
	case "velocity":
		return ServerVelocity, true
	case "leaves":
		return ServerLeaves, true
	case "waterfall":
		return ServerWaterfall, true
	case "bungeecord":
		return ServerBungeeCord, true
	case "thermos":
		return ServerThermos, true
	case "vanilla":
		return ServerVanilla, true
	case "fabric":
		return ServerFabric, true
	case "quilt":
		return ServerQuilt, true
	}
	return ServerJava, false
}

func ValidServerTypeNames() []string {
	return []string{
		"java", "vanilla", "paper", "spigot", "bukkit", "purpur", "folia", "pufferfish",
		"velocity", "leaves", "waterfall", "bungeecord", "thermos", "neoforge", "lexforge", "forge",
		"fabric", "quilt",
	}
}

func DetectServerType(versionName, motd, modType string) ServerType {
	v := strings.ToLower(versionName)
	m := strings.ToLower(motd)
	if strings.EqualFold(modType, "FML") {
		return ServerLexForge
	}
	for _, term := range softwareMatchers {
		if strings.Contains(v, term.term) || strings.Contains(m, term.term) {
			return term.typ
		}
	}
	return ServerVanilla
}

var versionTokenRe = regexp.MustCompile(`(?i)(\d+\.\d+(?:\.\d+)?)`)

func ExtractVersionToken(versionName string) (string, bool) {
	m := versionTokenRe.FindString(versionName)
	if m == "" {
		return "", false
	}
	return m, true
}
