package locales

import (
	"embed"
	"encoding/json"
	"strings"
)

//go:embed en.json hi.json
var files embed.FS

var catalogs = loadCatalogs()

func loadCatalogs() map[string]map[string]string {
	catalogs := make(map[string]map[string]string, 2)
	for _, language := range []string{"en", "hi"} {
		data, err := files.ReadFile(language + ".json")
		if err != nil {
			panic("embedded locale is missing: " + language)
		}
		var catalog map[string]string
		if err := json.Unmarshal(data, &catalog); err != nil {
			panic("embedded locale is invalid: " + language)
		}
		catalogs[language] = catalog
	}
	return catalogs
}

func Normalize(language string) string {
	language = strings.ToLower(strings.TrimSpace(language))
	if strings.HasPrefix(language, "hi") {
		return "hi"
	}
	return "en"
}

func Text(language, key string) string {
	language = Normalize(language)
	if value, ok := catalogs[language][key]; ok {
		return value
	}
	if value, ok := catalogs["en"][key]; ok {
		return value
	}
	return key
}

func All(language string) map[string]string {
	source := catalogs[Normalize(language)]
	copy := make(map[string]string, len(source))
	for key, value := range source {
		copy[key] = value
	}
	return copy
}
