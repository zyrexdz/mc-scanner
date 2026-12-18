package mc

import (
	"encoding/json"
	"fmt"
)

type Player struct {
	Name string `json:"name"`
}

type ServerInfo struct {
	VersionName   string   `json:"version_name"`
	Protocol      int      `json:"protocol"`
	MaxPlayers    int      `json:"max_players"`
	OnlinePlayers int      `json:"online_players"`
	Players       []Player `json:"players"`
	PlayerCount   int      `json:"player_count"`
	MOTD          string   `json:"motd"`
	ServerType    ServerType
	Software      string
	Favicon       string `json:"favicon"`
	ISP           string
}

type statusResponse struct {
	Version struct {
		Name     string `json:"name"`
		Protocol int    `json:"protocol"`
	} `json:"version"`
	Players struct {
		Max    int      `json:"max"`
		Online int      `json:"online"`
		Sample []Player `json:"sample"`
	} `json:"players"`
	Description any    `json:"description"`
	Favicon     string `json:"favicon"`
	ModInfo     struct {
		Type string `json:"type"`
	} `json:"modinfo"`
}

func ParseStatusJSON(raw string, maxPlayers int) (ServerInfo, error) {
	var r statusResponse
	if err := json.Unmarshal([]byte(raw), &r); err != nil {
		return ServerInfo{}, fmt.Errorf("invalid status json: %w", err)
	}
	info := ServerInfo{
		VersionName:   r.Version.Name,
		Protocol:      r.Version.Protocol,
		MaxPlayers:    r.Players.Max,
		OnlinePlayers: r.Players.Online,
		Favicon:       r.Favicon,
		MOTD:          ComponentText(r.Description),
	}
	for _, p := range r.Players.Sample {
		if p.Name == "" {
			continue
		}
		if maxPlayers > 0 && info.PlayerCount >= maxPlayers {
			break
		}
		info.Players = append(info.Players, Player{Name: p.Name})
		info.PlayerCount++
	}
	info.ServerType = DetectServerType(info.VersionName, info.MOTD, r.ModInfo.Type)
	info.Software = info.ServerType.String()
	return info, nil
}
