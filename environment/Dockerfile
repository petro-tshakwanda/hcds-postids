# Evaluation environment for "Capacity-Bounded Structural Adjudication of Post-Terminal Appends for
# Recovering Intrusion Detection False Negatives" (IEEE Access).
# Every tool is compiled from its official, version-pinned GitHub tag (environment/install/versions.env).
#
# Build on the host, from the repository root (first build takes 1-3 h, mostly Zeek and Suricata):
#     docker build -t hcds-postids:2.3 -f environment/Dockerfile .
# Offline / restricted-network variant (no snort.org, Emerging Threats or ClamAV access):
#     docker build --build-arg RULESET=bundled -t hcds-postids:2.3 -f environment/Dockerfile .
FROM ubuntu:24.04
ARG RULESET=full
ARG JOBS=
ENV DEBIAN_FRONTEND=noninteractive TZ=UTC LANG=C.UTF-8 PATH=/opt/zeek/bin:/opt/venv/bin:$PATH \
    HCDS_REPO=/work HCDS_DATA=/data SNORT_ETC=/usr/local/etc/snort HCDS_RULES=/opt/hcds/rules
# Each step copies only its own script, so that editing one tool does not rebuild the others.
COPY environment/install/versions.env environment/install/common.sh environment/install/00_apt_deps.sh /opt/install/
RUN /opt/install/00_apt_deps.sh
COPY environment/install/10_snort3.sh /opt/install/
RUN JOBS=${JOBS:-$(nproc)} /opt/install/10_snort3.sh
COPY environment/install/20_suricata.sh /opt/install/
RUN JOBS=${JOBS:-$(nproc)} /opt/install/20_suricata.sh
COPY environment/install/40_clamav.sh /opt/install/
RUN JOBS=${JOBS:-$(nproc)} /opt/install/40_clamav.sh
COPY environment/install/50_structural_tools.sh /opt/install/
RUN JOBS=${JOBS:-$(nproc)} /opt/install/50_structural_tools.sh
COPY environment/install/60_binwalk.sh /opt/install/
RUN JOBS=${JOBS:-$(nproc)} /opt/install/60_binwalk.sh
COPY environment/install/30_zeek.sh /opt/install/
RUN JOBS=${JOBS:-$(nproc)} /opt/install/30_zeek.sh
COPY environment/install/70_rules.sh /opt/install/
RUN RULESET=${RULESET} /opt/install/70_rules.sh
COPY environment/install/80_extras.sh /opt/install/
RUN /opt/install/80_extras.sh
COPY environment/install/85_encoders.sh manifests/corpora/encoders.lock /opt/install/
RUN /opt/install/85_encoders.sh /opt/install/encoders.lock
COPY environment/install/90_validators.sh /opt/install/
RUN /opt/install/90_validators.sh
COPY environment/requirements.txt /tmp/requirements.txt
RUN python3 -m venv /opt/venv && pip install --no-cache-dir -r /tmp/requirements.txt
COPY . /work
WORKDIR /work
RUN pip install --no-cache-dir -e /work && bash environment/print_versions.sh | tee /opt/hcds/VERSIONS.txt
CMD ["bash"]
