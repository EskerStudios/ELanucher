package main

import "encoding/json"

type VersionsManifest struct {
	Latest struct {
		Release  string `json:"release"`
		Snapshot string `json:"snapshot"`
	} `json:"latest"`
	Versions []struct {
		Ver  string `json:"id"`
		Type string `json:"type"`
		URL  string `json:"url"`
		SHA  string `json:"sha1"`
	} `json:"versions"`
}
type JarDownloads struct {
	Client struct {
		URL string `json:"url"`
		SHA string `json:"sha1"`
	} `json:"client"`
	Server struct {
		URL string `json:"url"`
		SHA string `json:"sha1"`
	} `json:"server"`
}
type Rule struct {
	Action string `json:"action"`
	OS     struct {
		Name string `json:"name"`
		ARCH string `json:"arch"`
	} `json:"os"`
}
type Library struct {
	Name      string `json:"name"`
	Downloads struct {
		Artifact struct {
			Path string `json:"path"`
			SHA  string `json:"sha1"`
			URL  string `json:"url"`
		} `json:"artifact"`
	} `json:"downloads"`
	Rules []Rule `json:"rules"`
}
type TargetManifest struct {
	Flags struct {
		JVM []json.RawMessage `json:"jvm"`
	} `json:"arguments"`
	AssetIndex struct {
		ID  string `json:"id"`
		SHA string `json:"sha1"`
		URL string `json:"url"`
	} `json:"assetIndex"`
	Downloads   JarDownloads `json:"downloads"`
	JavaVersion struct {
		Component string `json:"component"` // example java-runtime-epsilon
		Version   int    `json:"majorVersion"`
	}
	Library   []Library `json:"libraries"`
	MainClass string    `json:"mainClass"`
	Type      string    `json:"type"`
}
type IndexManifest struct {
	Objects map[string]struct {
		Hash string `json:"hash"`
	} `json:"objects"`
}
type JavaManifest struct {
	Binary struct {
		Package struct {
			URL    string `json:"link"`
			Name   string `json:"name"`
			SHA256 string `json:"checksum"`
		} `json:"package"`
	} `json:"binary"`
}
type ArgumentEntry struct {
	Rules []Rule          `json:"rules"`
	Value json.RawMessage `json:"value"` // потому что там либо строка, либо []string
}
