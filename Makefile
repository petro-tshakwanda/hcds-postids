# Convenience targets. `image`, `image-offline` and `shell` run on the HOST; every other target
# runs INSIDE the container opened by `make shell` (see README, section 3).
IMAGE ?= hcds-postids:2.0
DATA  ?= $(PWD)/data

.PHONY: image image-offline shell versions test smoke reproduce report verify analytic clean

image:            ## build the evaluation image with full rule sets (host)
	docker build -t $(IMAGE) -f environment/Dockerfile .

image-offline:    ## build without snort.org / Emerging Threats / ClamAV access (host)
	docker build --build-arg RULESET=bundled -t $(IMAGE) -f environment/Dockerfile .

shell:            ## open the container with the repository at /work and ./data at /data (host)
	mkdir -p $(DATA) && docker run --rm -it --network host --cap-add NET_ADMIN --cap-add NET_RAW \
	    -v $(PWD):/work -v $(DATA):/data -w /work $(IMAGE) bash

versions:         ## record tool versions and the installed rule fingerprint
	bash environment/print_versions.sh | tee environment/VERSIONS.local.txt
	cp $${HCDS_RULES:-/opt/hcds/rules}/RULES.lock manifests/RULES.local.lock 2>/dev/null || true

test:             ## unit tests of HCD-S
	python3 -m pytest -q tests

smoke:            ## whole pipeline on 48 synthetic carriers (~1 min, no corpora, no engines)
	python3 experiments/00_synthetic_carriers.py --cohort SMOKE --per-format 16
	bash experiments/run_cohort.sh SMOKE --no-engines
	python3 experiments/31_cost_bench.py --cohort SMOKE --warmup 5

reproduce:        ## every experiment of the article, in order (~6-8 h)
	bash experiments/reproduce_all.sh

report:           ## tables, figures and numbers.tex (MANUSCRIPT=dir, default ../manuscript)
	bash experiments/reproduce_all.sh report

verify:           ## re-hash every evaluated object and compare with manifests/derivatives
	VERIFY=1 bash experiments/reproduce_all.sh locks

analytic:         ## analytical projections (M/G/1, prevalence) and Proposition 1
	python3 experiments/32_mg1.py
	python3 experiments/33_prevalence.py
	python3 experiments/34_capacity_bound.py

clean:
	rm -rf $(DATA)/SMOKE
