.PHONY: build

build:
	mkdir -p ./bin
	@version=dev; \
	commit=$$(git rev-parse --verify HEAD 2>/dev/null) || commit=; \
	set --; \
	for tag in $$(git tag --list 'v*' 2>/dev/null | grep -E '^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$$'); do \
		set -- "$$@" "--match=$$tag"; \
	done; \
	if [ -n "$$commit" ] && [ "$$#" -gt 0 ] && tag=$$(git describe --tags --abbrev=0 "$$@" "$$commit" 2>/dev/null); then \
		version="dev-$$tag"; \
	fi; \
	go build -ldflags "-X main.version=$$version -X main.commit=$$commit" -o ./bin/tropa .
