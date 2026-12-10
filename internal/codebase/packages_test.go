package codebase

import (
	"context"
	"strings"
	"testing"
)

func TestPackages(t *testing.T) {
	root := writeTree(t, map[string]string{
		"package.json": `{"name":"@acme/web","dependencies":{"lodash":"^4"},"devDependencies":{"jest":"29"}}`,
		"package-lock.json": `{"lockfileVersion":3,"packages":{
  "": {"name":"@acme/web"},
  "node_modules/lodash": {"version":"4.17.15","license":"MIT"},
  "node_modules/jest": {"version":"29.0.0","dev":true},
  "node_modules/string-width-cjs": {"name":"string-width","version":"4.2.3"},
  "node_modules/local": {"version":"file:../local","link":true},
  "node_modules/@acme/ui": {"version":"1.0.0"}
}}`,
		"web/yarn.lock":          "# yarn lockfile v1\n\n\"@babel/core@^7.0.0\", \"@babel/core@^7.1.0\":\n  version \"7.1.2\"\n  resolved \"x\"\n\nstring-width-cjs@npm:string-width@^4.2.0:\n  version \"4.2.3\"\n\nmy-lib@workspace:packages/lib:\n  version \"0.0.0\"\n",
		"web/package.json":       `{"dependencies":{"@babel/core":"^7"}}`,
		"mobile/pnpm-lock.yaml":  "lockfileVersion: '6.0'\n\npackages:\n\n  /axios@0.21.1:\n    resolution: {integrity: x}\n    dev: false\n\n  /@types/node@20.1.0(typescript@5.0.0):\n    resolution: {integrity: x}\n    dev: true\n",
		"mobile/package.json":    `{"dependencies":{"axios":"0.21.1"}}`,
		"api/requirements.txt":   "Django==3.2.0\nrequests>=2\n-e .\nflask[async]==2.0.1  # pinned\n",
		"api/poetry.lock":        "[[package]]\nname = \"jinja2\"\nversion = \"2.10\"\ncategory = \"main\"\n\n[[package]]\nname = \"pytest\"\nversion = \"7.0.0\"\ncategory = \"dev\"\n",
		"php/composer.lock":      `{"packages":[{"name":"laravel/framework","version":"v8.0.0","license":["MIT"]}],"packages-dev":[{"name":"phpunit/phpunit","version":"9.5.0"}]}`,
		"php/composer.json":      `{"require":{"laravel/framework":"^8"}}`,
		"go/go.mod":              "module x\n\ngo 1.21\n\ntoolchain go1.21.3\n\nrequire (\n\tgithub.com/gin-gonic/gin v1.6.0\n\tgolang.org/x/text v0.3.5 // indirect\n)\n\nrequire github.com/lib/pq v1.10.0\n",
		"rb/Gemfile.lock":        "GEM\n  remote: https://rubygems.org/\n  specs:\n    rails (6.0.0)\n      actionpack (= 6.0.0)\n    nokogiri (1.10.0-x86_64-linux)\n\nPLATFORMS\n  ruby\n",
		"rs/Cargo.lock":          "[[package]]\nname = \"myapp\"\nversion = \"0.1.0\"\n\n[[package]]\nname = \"time\"\nversion = \"0.1.43\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n",
		"java/pom.xml":           "<project><properties><jackson.version>2.9.0</jackson.version></properties><dependencies><dependency><groupId>com.fasterxml.jackson.core</groupId><artifactId>jackson-databind</artifactId><version>${jackson.version}</version></dependency><dependency><groupId>junit</groupId><artifactId>junit</artifactId><version>4.12</version><scope>test</scope></dependency></dependencies></project>",
		"net/packages.lock.json": `{"version":1,"dependencies":{"net8.0":{"Newtonsoft.Json":{"type":"Direct","resolved":"12.0.1"}}}}`,
		"legacy/package.json":    `{"dependencies":{"express":"^4"}}`,
	})
	r, err := Open(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	pkgs, info := r.Packages()
	got := map[string]Package{}
	for _, p := range pkgs {
		got[p.Ecosystem+" "+p.Name+" "+p.Version] = p
	}
	want := []string{
		"npm lodash 4.17.15", "npm jest 29.0.0", "npm string-width 4.2.3", "npm @acme/ui 1.0.0", "npm @babel/core 7.1.2",
		"npm axios 0.21.1", "npm @types/node 20.1.0", "PyPI Django 3.2.0", "PyPI flask 2.0.1", "PyPI jinja2 2.10", "PyPI pytest 7.0.0",
		"Packagist laravel/framework 8.0.0", "Packagist phpunit/phpunit 9.5.0", "Go github.com/gin-gonic/gin 1.6.0", "Go golang.org/x/text 0.3.5",
		"Go github.com/lib/pq 1.10.0", "Go stdlib 1.21.3", "RubyGems rails 6.0.0", "RubyGems nokogiri 1.10.0", "crates.io time 0.1.43",
		"Maven com.fasterxml.jackson.core:jackson-databind 2.9.0", "Maven junit:junit 4.12", "NuGet Newtonsoft.Json 12.0.1",
	}
	for _, w := range want {
		if _, ok := got[w]; !ok {
			t.Errorf("missing %s", w)
		}
	}
	for k := range got {
		if strings.Contains(k, "local") || strings.Contains(k, "my-lib") || strings.Contains(k, "myapp") || strings.Contains(k, "actionpack") || strings.Contains(k, "string-width-cjs") {
			t.Errorf("unexpected package %s", k)
		}
	}
	for _, dev := range []string{"npm jest 29.0.0", "npm @types/node 20.1.0", "PyPI pytest 7.0.0", "Packagist phpunit/phpunit 9.5.0", "Maven junit:junit 4.12"} {
		if !got[dev].Dev {
			t.Errorf("%s is a dev dependency", dev)
		}
	}
	if l := got["npm lodash 4.17.15"]; l.License != "MIT" || l.File != "package-lock.json" || l.Line != 3 {
		t.Errorf("lodash entry: %+v", l)
	}
	if l := got["Packagist laravel/framework 8.0.0"]; l.License != "MIT" {
		t.Errorf("composer license: %+v", l)
	}
	if strings.Join(info.Unlocked, ",") != "api/requirements.txt (1 unpinned),legacy/package.json" {
		t.Errorf("unlocked = %v", info.Unlocked)
	}
	if r.OwnScope() != "@acme" {
		t.Errorf("own scope = %q", r.OwnScope())
	}
}
