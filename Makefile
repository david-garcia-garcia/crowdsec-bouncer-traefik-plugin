.PHONY: default lint test yaegi_test vendor clean e2e_mock e2e_pester test_realredis

export GO111MODULE=on

# Binary/mock suite (Traefik binary + mock LAPI). CI job "e2e (binary + mock LAPI)".
# Real-stack Pester suite (Docker Traefik + Crowdsec): make e2e_pester / tests/e2e/real/Test-Integration.ps1
# Go-layer Dragonfly: make test_realredis (not part of make test; needs Docker).
E2E_MOCK_SCENARIOS := $(notdir $(wildcard tests/e2e/mock/scenarios/*))

default: lint test

lint:
	golangci-lint run

test:
	go test -v -cover ./...

yaegi_test:
	yaegi test -v .

e2e_mock: $(addprefix e2e_mock_,$(E2E_MOCK_SCENARIOS))

e2e_mock_%:
	bash ./tests/e2e/mock/scenarios/$*/run.sh

e2e_pester:
	pwsh -File ./tests/e2e/real/Test-Integration.ps1

# DecisionStore and rate-limit go test against Dragonfly (same image as Pester). Untagged go test stays docker-free.
test_realredis:
	docker compose -f tests/e2e/go/docker-compose.yml up -d
	go test -tags realredis -count=1 ./pkg/captcha ./pkg/decisionstore ./pkg/ratelimit ; status=$$? ; \
	docker compose -f tests/e2e/go/docker-compose.yml down -v --remove-orphans ; \
	exit $$status

vendor:
	go mod vendor

clean:
	rm -rf ./vendor

# Docker stacks at the root of this repository.
.PHONY: run restart show_logs run_local restart_local show_local_logs

run:
	docker compose -f docker-compose.yml up -d --remove-orphans

restart:
	docker compose -f docker-compose.yml restart

show_logs:
	docker compose -f docker-compose.yml logs -f

run_local:
	docker compose -f docker-compose.local.yml up -d --remove-orphans

restart_local:
	docker compose -f docker-compose.local.yml restart

show_local_logs:
	docker compose -f docker-compose.local.yml logs -f

# Docker examples: run_<name> and restart_<name>, for example run_captcha.
# To add one, list its name here and its folder under examples/ below.
EXAMPLES := appsec behindproxy cacheredis captcha custom_ban_page custom_captcha geoenrich modsecurity standalone tlsauth trustedips

DIR_appsec := appsec-enabled
DIR_behindproxy := behind-proxy
DIR_cacheredis := redis-cache
DIR_captcha := captcha
DIR_custom_ban_page := custom-ban-page
DIR_custom_captcha := custom-captcha
DIR_geoenrich := geoenrich-decisions
DIR_modsecurity := modsecurity
DIR_standalone := standalone-mode
DIR_tlsauth := tls-auth
DIR_trustedips := trusted-ips

RUN_EXAMPLES := $(addprefix run_,$(EXAMPLES))
RESTART_EXAMPLES := $(addprefix restart_,$(EXAMPLES))
.PHONY: $(RUN_EXAMPLES) $(RESTART_EXAMPLES) geoblock clean_all_docker

$(RUN_EXAMPLES): run_%:
	docker compose -f examples/$(DIR_$*)/docker-compose.yml up -d --remove-orphans

$(RESTART_EXAMPLES): restart_%:
	docker compose -f examples/$(DIR_$*)/docker-compose.yml restart

# The modsecurity example with the nginx sidecar instead of the Apache one.
.PHONY: run_modsecurity_nginx
run_modsecurity_nginx:
	docker compose -f examples/modsecurity/docker-compose.yml -f examples/modsecurity/docker-compose.nginx.yml up -d --remove-orphans

# The modsecurity example with the Coraza sidecar instead of the Apache one.
.PHONY: run_modsecurity_coraza
run_modsecurity_coraza:
	docker compose -f examples/modsecurity/docker-compose.yml -f examples/modsecurity/docker-compose.coraza.yml up -d --remove-orphans

# The geoenrich example loads a second plugin from a local clone.
GEOBLOCK_TAG := v1.2.0
GEOBLOCK_DIR := examples/geoenrich-decisions/geoblock

run_geoenrich: geoblock

geoblock:
	@if [ ! -f "$(GEOBLOCK_DIR)/plugin.go" ]; then \
		git clone --depth 1 --branch $(GEOBLOCK_TAG) https://github.com/david-garcia-garcia/traefik-geoblock.git $(GEOBLOCK_DIR); \
	fi

# Stops every stack above and removes its containers. Volumes are kept.
clean_all_docker:
	@set -e; for f in $(foreach e,$(EXAMPLES),examples/$(DIR_$(e))/docker-compose.yml) docker-compose.local.yml docker-compose.yml; do \
		echo "docker compose -f $$f down --remove-orphans"; \
		docker compose -f $$f down --remove-orphans; \
	done

.PHONY: run_binaryvm clean_vagrant show_metrics show_decisions

run_binaryvm:
	cd examples/binary-vm/ && sudo vagrant up

clean_vagrant:
	cd examples/binary-vm/ && sudo vagrant destroy -f

# These need a running stack with a container named crowdsec.
show_metrics:
	docker exec crowdsec cscli metrics

show_decisions:
	docker exec crowdsec cscli decisions list
