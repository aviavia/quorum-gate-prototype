#!/bin/bash
# Runs ON the test server during the stage 5 live run, started by
# "stage5check" through AWS Systems Manager. Never run it anywhere else.
#
#   build     install the tools, make the keys, build the checker's image
#   start     fetch the signing key pair, start the enclave, the log
#             database, three verifiers and the gate in enforce mode
#   request   hand one request and its identity proof to the gate
#   misuse    play a taken-over gate (stage5tool misuse)
#   report    build the evidence report from the log
#
# Settings come from the environment: REGION BUCKET ACCOUNT ISSUER AUDIENCE
# SUBJECT ROLE TOKEN_KEY_ID ID_ISSUER VENDORS PARAMS, and from "start" on
# also KMS_KEY_ID; for request and misuse also NAME, and for misuse
# OTHER_TARGET and SPARE_VAULT.
#
# The parts taken from the stage 3 script ran live on 2026-12-19. The rest
# (the database, the services) has NOT run anywhere yet.
set -u
PHASE="$1"
cd /opt/qg
TAG="${NAME:-$PHASE}"
OUT="/opt/qg/$TAG.results"
: > "$OUT"
exec > "/opt/qg/$TAG.log" 2>&1
set -x

res() { echo "RESULT|$1|$2|${3:-}" >> "$OUT"; }

# Every phase copies the kit down again, which drops the programs' run
# permission (found live in stage 5).
chmod +x gate verifier checker report stage5tool standinverifier 2> /dev/null

# Commands sent through Systems Manager run without a login shell, so the
# enclave tool's settings are not loaded (found live in stage 3).
[ -f /etc/profile.d/nitro-cli-env.sh ] && . /etc/profile.d/nitro-cli-env.sh
export NITRO_CLI_BLOBS="${NITRO_CLI_BLOBS:-/usr/share/nitro_enclaves/blobs}"
export NITRO_CLI_ARTIFACTS="${NITRO_CLI_ARTIFACTS:-/opt/qg/artifacts}"
mkdir -p "$NITRO_CLI_ARTIFACTS"
finish() {
  aws s3 cp "$OUT" "s3://$BUCKET/out/$TAG.results" --region "$REGION"
  aws s3 cp "/opt/qg/$TAG.log" "s3://$BUCKET/out/$TAG.log" --region "$REGION"
  exit 0
}
trap finish EXIT

K=/opt/qg/keys
DB="postgres:///quorum_gate?host=/var/run/postgresql"

# The settings the gate, the report and the misuse tool share.
gate_env() {
  export QG_GATE_MODE=enforce QG_GATE_LISTEN=127.0.0.1:8080 QG_GATE_RULES_PATH=/opt/qg/rules.cedar
  export QG_GATE_VERIFIERS_PATH=/opt/qg/verifiers.json QG_GATE_SIGNING_KEY_PATH=$K/gate.key
  export QG_LOG_DATABASE_URL="$DB"
  export QG_GATE_IDENTITY_AUDIENCE=quorum-gate QG_GATE_IDENTITY_ISSUERS_PATH=/opt/qg/issuers.json
  # Facts about a target: "aws" reads them with the server's read-only
  # rights; "none" leaves the fact rules refusing. Not yet run live.
  export QG_GATE_FACTS="${FACTS:-aws}" QG_GATE_ACCOUNT_ENVIRONMENTS="$ACCOUNT=test"
  export QG_GATE_ROLE_NAME="$ROLE" QG_GATE_ACCOUNTS="$ACCOUNT" QG_GATE_CHECKER_CID=16
  export QG_GATE_SIGNING_KMS_KEY_ID="$KMS_KEY_ID" QG_GATE_SIGNING_KEY_REGION="$REGION" QG_GATE_SIGNING_KEY_BLOB_PATH=/opt/qg/pair.blob
  export AWS_REGION="$REGION"
}

case "$PHASE" in
build)
  dnf install -y aws-nitro-enclaves-cli aws-nitro-enclaves-cli-devel docker git jq postgresql15-server \
    || { res "Tools installed" FAIL "dnf failed"; exit 0; }
  systemctl enable --now docker
  res "Tools installed" PASS

  chmod +x gate verifier checker report stage5tool standinverifier 2> /dev/null || true
  id quorum > /dev/null 2>&1 || useradd --system quorum
  mkdir -p $K && ./stage5tool keys -dir $K \
    && ./stage5tool verifiers -dir $K -out verifiers.json \
    && ./stage5tool trust -dir $K -out trust.json -account "$ACCOUNT" -issuer "$ISSUER" -audience "$AUDIENCE" \
         -subject "$SUBJECT" -role "$ROLE" -token-key-id "$TOKEN_KEY_ID" \
    || { res "Keys and checker settings made" FAIL "see build.log"; exit 0; }
  echo "[{\"account\":\"$ACCOUNT\",\"issuer\":\"$ID_ISSUER\"}]" > issuers.json
  chown -R quorum $K && chmod 600 $K/*.key
  res "Keys and checker settings made" PASS

  # AWS's own enclave tool, built from AWS's source at the commit that
  # ran live in stage 3.
  rm -rf sdk app
  git clone https://github.com/aws/aws-nitro-enclaves-sdk-c sdk \
    && (cd sdk && git checkout dc2d234deecf86e50a9ce3e1cb07b6ac8fd0427b \
        && docker build --target kmstool-enclave-cli -t kmstool-enclave-cli -f containers/Dockerfile.al2 .) \
    || { res "AWS enclave tool built" FAIL "see build.log in the bucket"; exit 0; }
  mkdir app
  id=$(docker create kmstool-enclave-cli)
  docker cp "$id:/kmstool_enclave_cli" app/ && docker cp "$id:/usr/lib64/libnsm.so" app/ \
    || { res "AWS enclave tool built" FAIL "tool not found in the built image"; exit 0; }
  docker rm "$id"
  res "AWS enclave tool built" PASS

  cp checker trust.json Dockerfile app/
  docker build -t qg-checker app \
    && nitro-cli build-enclave --docker-uri qg-checker:latest --output-file checker.eif > checker.json \
    || { res "Checker image built" FAIL "see build.log in the bucket"; exit 0; }
  sed -i 's/^memory_mib:.*/memory_mib: 2048/; s/^cpu_count:.*/cpu_count: 1/' /etc/nitro_enclaves/allocator.yaml
  systemctl enable --now nitro-enclaves-allocator.service || { res "Enclave memory set aside" FAIL "allocator did not start"; exit 0; }
  M=$(jq -r .Measurements.PCR0 checker.json)
  if [ ${#M} -eq 96 ]; then
    res "Checker image built" PASS
    echo "MEASUREMENT|$M" >> "$OUT"
  else
    res "Checker image built" FAIL "no measurement"
  fi
  ;;

start)
  pgrep -x vsock-proxy > /dev/null || (nohup vsock-proxy 8000 "kms.$REGION.amazonaws.com" 443 > proxy.log 2>&1 &)
  if aws kms generate-data-key-pair-without-plaintext --key-id "$KMS_KEY_ID" --key-pair-spec ECC_NIST_P256 --region "$REGION" > pair.json; then
    jq -r .PrivateKeyCiphertextBlob pair.json > pair.blob
    jq -r .PublicKey pair.json > pair.pub
    aws s3 cp pair.pub "s3://$BUCKET/out/pair.pub" --region "$REGION"
    res "The signing key pair was made and never returned in the clear" PASS
  else
    res "The signing key pair was made and never returned in the clear" FAIL "see start.log"; exit 0
  fi

  nitro-cli terminate-enclave --all || true
  nitro-cli run-enclave --eif-path checker.eif --cpu-count 1 --memory 2048 --enclave-cid 16 \
    && res "The checker is running in its enclave" PASS \
    || { res "The checker is running in its enclave" FAIL "see start.log"; exit 0; }

  # The log database. The gate reaches it over a local socket as the
  # system user "quorum", so no password exists.
  [ -d /var/lib/pgsql/data/base ] || postgresql-setup --initdb
  systemctl enable --now postgresql \
    && sudo -u postgres psql -tc "select 1 from pg_roles where rolname='quorum'" | grep -q 1 \
       || sudo -u postgres createuser quorum
  sudo -u postgres psql -tc "select 1 from pg_database where datname='quorum_gate'" | grep -q 1 \
    || sudo -u postgres createdb quorum_gate
  # The table is created by the database's owner, not by the gate's user,
  # so the gate cannot drop it or its triggers (nothing created it before:
  # found live in stage 5). UPDATE is granted only because the store's
  # LOCK TABLE ... IN EXCLUSIVE MODE requires it; the trigger rejects every
  # update.
  sudo -u postgres psql -v ON_ERROR_STOP=1 -c "ALTER DATABASE quorum_gate OWNER TO postgres" \
    && sudo -u postgres psql -v ON_ERROR_STOP=1 -d quorum_gate -f /opt/qg/schema.sql \
    && sudo -u postgres psql -v ON_ERROR_STOP=1 -d quorum_gate -c "GRANT SELECT, INSERT, UPDATE ON decision_log TO quorum" \
    || { res "The log database is running" FAIL "the log table could not be created; see start.log"; exit 0; }
  if sudo -u quorum psql "$DB" -c "select count(*) from decision_log" > /dev/null; then
    res "The log database is running" PASS
  else
    res "The log database is running" FAIL "see start.log"; exit 0
  fi

  # Three verifiers, each with its own signing key and its own vendor. On
  # one server, for this run only. Each model key is read from the
  # parameter store straight into that one process and is never printed.
  # Each approver keeps its own signed record of requests, in its own
  # directory. Only when it reads facts; a record needs a fact reader.
  mkdir -p /opt/qg/record && chown quorum /opt/qg/record
  recdir() { [ "${FACTS:-aws}" = aws ] && echo "/opt/qg/record/$1"; }
  pkill -x verifier || true
  pkill -x standinverifier || true
  if [ "$VENDORS" = "standin" ]; then
    # A TEST OF THE TOKEN PATH. Stand-in approvers with fixed answers take
    # the place of the three models: two approve, one refuses. No AI model
    # is called and no model key exists on this server.
    i=0
    for answer in approve approve refuse; do
      i=$((i+1))
      sudo -u quorum env QG_STANDIN_ID="standin-$i" QG_STANDIN_ANSWER="$answer" \
        QG_STANDIN_SIGNING_KEY_PATH=$K/standin-$i.key QG_STANDIN_LISTEN="127.0.0.1:$((8080+i))" QG_STANDIN_RULES_PATH=/opt/qg/rules.cedar \
        QG_STANDIN_GATE_PUBLIC_KEY_PATH=$K/gate.pub QG_STANDIN_IDENTITY_AUDIENCE=quorum-gate \
        QG_STANDIN_IDENTITY_ISSUERS_PATH=/opt/qg/issuers.json \
        QG_STANDIN_FACTS="${FACTS:-aws}" QG_STANDIN_ACCOUNT_ENVIRONMENTS="$ACCOUNT=test" QG_STANDIN_RECORD_DIR="$(recdir standin-$i)" AWS_REGION="$REGION" nohup ./standinverifier > "verifier$i.log" 2>&1 &
    done
  fi
  i=0
  for vendor in $(echo "$VENDORS" | tr ',' ' ' | sed 's/^standin$//'); do
    i=$((i+1))
    set +x
    key=$(aws ssm get-parameter --region "$REGION" --with-decryption --name "$PARAMS/$vendor" --query Parameter.Value --output text)
    if [ -z "$key" ]; then set -x; res "Verifier v$i ($vendor) started" FAIL "no model key in the parameter store"; exit 0; fi
    sudo -u quorum env QG_VERIFIER_ID="v$i" QG_VERIFIER_MODEL_VENDOR="$vendor" QG_VERIFIER_MODEL_API_KEY="$key" \
      QG_VERIFIER_SIGNING_KEY_PATH=$K/v$i.key QG_VERIFIER_LISTEN="127.0.0.1:$((8080+i))" QG_VERIFIER_RULES_PATH=/opt/qg/rules.cedar \
      QG_VERIFIER_GATE_PUBLIC_KEY_PATH=$K/gate.pub QG_VERIFIER_IDENTITY_AUDIENCE=quorum-gate \
      QG_VERIFIER_IDENTITY_ISSUERS_PATH=/opt/qg/issuers.json \
      QG_VERIFIER_FACTS="${FACTS:-aws}" QG_VERIFIER_ACCOUNT_ENVIRONMENTS="$ACCOUNT=test" QG_VERIFIER_RECORD_DIR="$(recdir v$i)" AWS_REGION="$REGION" nohup ./verifier > "verifier$i.log" 2>&1 &
    key=""
    set -x
  done
  sleep 3
  for n in 1 2 3; do
    if (exec 3<>/dev/tcp/127.0.0.1/$((8080+n))) 2> /dev/null; then
      res "Approver $n started ($VENDORS)" PASS
    else
      res "Approver $n started ($VENDORS)" FAIL "$(tail -c 200 verifier$n.log | tr '\n|' '  ')"
    fi
  done

  pkill -x gate || true
  gate_env
  sudo -u quorum --preserve-env nohup ./gate > gate.log 2>&1 &
  sleep 3
  if (exec 3<>/dev/tcp/127.0.0.1/8080) 2> /dev/null; then
    res "The gate started in enforce mode" PASS
  else
    res "The gate started in enforce mode" FAIL "$(tail -c 300 gate.log | tr '\n|' '  ')"
  fi
  ;;

request)
  # The request and its proof were fetched from the bucket with the kit.
  # The proof is kept out of this log.
  set +x
  printf 'X-Quorum-Identity-Proof: %s' "$(cat "in/$NAME.proof")" > header.txt
  set -x
  curl -s -o answer.json -w 'STATUS|%{http_code}\nSECONDS|%{time_total}\n' -X POST http://127.0.0.1:8080/v1/requests \
    -H @header.txt --data-binary "@in/$NAME.json" >> "$OUT"
  rm -f header.txt
  echo "ANSWER|$(jq -r '[.outcome, .reason // ""] | join("/")' answer.json)" >> "$OUT"
  ;;

misuse)
  gate_env
  sudo -u quorum --preserve-env ./stage5tool misuse -dir $K -body "in/$NAME.json" -proof "in/$NAME.proof" \
    -other-target "$OTHER_TARGET" -spare-vault "$SPARE_VAULT" -role "$ROLE" -kms-key-id "$KMS_KEY_ID" -blob /opt/qg/pair.blob >> "$OUT" 2> misuse.err \
    || res "A taken-over gate: the test ran" FAIL "$(tail -c 300 misuse.err | tr '\n|' '  ')"
  ;;

report)
  gate_env
  # The report runs as the gate's user, which cannot write in /opt/qg
  # (found live in stage 5).
  mkdir -p /opt/qg/reports && chown quorum /opt/qg/reports
  if sudo -u quorum --preserve-env ./report -rules rules.cedar -verifiers verifiers.json -out reports/report.md; then
    aws s3 cp reports/report.md "s3://$BUCKET/out/report.md" --region "$REGION"
    res "The evidence report was built from the log" PASS
  else
    res "The evidence report was built from the log" FAIL "see report.log"
  fi
  ;;

*)
  res "Unknown phase $PHASE" FAIL
  ;;
esac
