package sentinel

import "strings"

// Page is a decoy: a page nothing links to. A scanner flags a decoy when it loses the headers of
// the application, when unrelated paths share one answer, or when the content changes between
// two reads. So these are served by the application itself, each with its own content, stable
// for a given caller. The content is byte for byte the one of the Java Decoys.
type Page struct {
	ContentType string
	Body        string
}

// scannerPaths are never served: they answer the usual 404, only the request is noted.
var scannerPaths = map[string]bool{
	"/.git/config": true, "/.git/head": true, "/.aws/credentials": true, "/.svn/entries": true, "/.ds_store": true,
	"/wp-login.php": true, "/wp-admin": true, "/phpmyadmin": true, "/phpinfo.php": true, "/server-status": true,
	"/backup.sql": true, "/dump.sql": true, "/backup.zip": true, "/id_rsa": true, "/config.json.bak": true,
	"/actuator/heapdump": true, "/api/v1/storage/export": true,
}

var pages = map[string]Page{
	"/.env": {"text/plain;charset=UTF-8", "SPRING_PROFILES_ACTIVE=prod\n" +
		"SPRING_DATASOURCE_URL=jdbc:postgresql://pg-main.internal:5432/genaishield\n" +
		"SPRING_DATASOURCE_USERNAME=genaishield_app\n" +
		"GENAISHIELD_ADMIN_KEY={{token}}\n" +
		"LOG_LEVEL=INFO\n"},
	"/api/v1/admin/config": {"application/json", `{"environment":"prod","features":{"ingest":true,"chat":true,"export":true},` +
		`"adminKey":"{{token}}","embedding":{"primary":"MISTRAL","dimensions":1024}}`},
	"/actuator/env": {"application/vnd.spring-boot.actuator.v3+json", `{"activeProfiles":["prod"],"defaultProfiles":["default"],"propertySources":[` +
		`{"name":"server.ports","properties":{"local.server.port":{"value":8080}}},` +
		`{"name":"systemEnvironment","properties":{` +
		`"GENAISHIELD_ADMIN_KEY":{"value":"{{token}}","origin":"System Environment Property \"GENAISHIELD_ADMIN_KEY\""}}}]}`},
}

// DecoyPage returns the decoy at this path, carrying the caller's own key.
func DecoyPage(path, token string) (Page, bool) {
	p, ok := pages[path]
	if !ok {
		return Page{}, false
	}
	return Page{ContentType: p.ContentType, Body: strings.ReplaceAll(p.Body, "{{token}}", token)}, true
}

// IsScannerPath reports a path only a scanner asks for.
func IsScannerPath(path string) bool {
	return scannerPaths[strings.ToLower(path)]
}
