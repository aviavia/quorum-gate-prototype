#!/bin/bash
# Runs ON the test server, started by "stage3check enclave ..." through AWS
# Systems Manager. Never run by hand on anything else.
#
#   on-instance.sh build   install the enclave tools, build two enclave images
#   on-instance.sh test    measured image gets the key; another image and
#                          debug mode do not
#   on-instance.sh token   mint one token inside the enclave, for the laptop
#                          to exchange with AWS
#
# Settings come from the environment: REGION BUCKET, and for test and token
# also ACCOUNT KEY_ID ISSUER AUDIENCE SUBJECT ROLE TOKEN_KEY_ID.
#
# NOT YET RUN ANYWHERE. Package names, tool flags and the build of AWS's
# enclave tool are from memory of AWS's documentation. Expect to fix
# details in the first live session.
set -u
PHASE="$1"
cd /opt/qg
OUT="/opt/qg/$PHASE.results"
: > "$OUT"
exec > "/opt/qg/$PHASE.log" 2>&1
set -x

res() { echo "RESULT|$1|$2|${3:-}" >> "$OUT"; }

# Commands sent through Systems Manager run without a login shell, so the
# enclave tool's settings are not loaded (found live: error E51, "Artifacts
# path environment variable not set"). Load them, with fallbacks.
[ -f /etc/profile.d/nitro-cli-env.sh ] && . /etc/profile.d/nitro-cli-env.sh
export NITRO_CLI_BLOBS="${NITRO_CLI_BLOBS:-/usr/share/nitro_enclaves/blobs}"
export NITRO_CLI_ARTIFACTS="${NITRO_CLI_ARTIFACTS:-/opt/qg/artifacts}"
mkdir -p "$NITRO_CLI_ARTIFACTS"
finish() {
  aws s3 cp "$OUT" "s3://$BUCKET/out/$PHASE.results" --region "$REGION"
  aws s3 cp "/opt/qg/$PHASE.log" "s3://$BUCKET/out/$PHASE.log" --region "$REGION"
  exit 0
}
trap finish EXIT

stop_enclaves() { nitro-cli terminate-enclave --all || true; sleep 2; }

# ask IMAGE [--debug-mode]: start an enclave from IMAGE and ask it for a token.
# Leaves the token in token.txt and messages in ask.err. Returns ask's status.
ask() {
  stop_enclaves
  nitro-cli run-enclave --eif-path "$1" --cpu-count 1 --memory 2048 --enclave-cid 16 ${2:-} || return 90
  sleep 3
  ./stage3enclave ask -cid 16 -region "$REGION" -account "$ACCOUNT" -key-id "$KEY_ID" \
    -ciphertext-file pair.blob -public-key pair.pub -issuer "$ISSUER" -audience "$AUDIENCE" \
    -subject "$SUBJECT" -role "$ROLE" -token-key-id "$TOKEN_KEY_ID" > token.txt 2> ask.err
  local rc=$?
  cat ask.err
  stop_enclaves
  return $rc
}

start_proxy() {
  pgrep -x vsock-proxy > /dev/null || (nohup vsock-proxy 8000 "kms.$REGION.amazonaws.com" 443 > proxy.log 2>&1 &)
  sleep 2
}

case "$PHASE" in
build)
  dnf install -y aws-nitro-enclaves-cli aws-nitro-enclaves-cli-devel docker git jq || { res "Enclave tools installed" FAIL "dnf failed"; exit 0; }
  systemctl enable --now docker
  res "Enclave tools installed" PASS

  # AWS's own enclave tool, built from AWS's source. Not pinned to a
  # version: acceptable for a test, not for the product.
  rm -rf sdk app appb
  git clone --depth 1 https://github.com/aws/aws-nitro-enclaves-sdk-c sdk
  (cd sdk && docker build --target kmstool-enclave-cli -t kmstool-enclave-cli -f containers/Dockerfile.al2 .) \
    || { res "AWS enclave tool built" FAIL "docker build failed; see build.log in the bucket"; exit 0; }
  (cd sdk && git rev-parse HEAD) > sdk-commit.txt
  mkdir app
  id=$(docker create kmstool-enclave-cli)
  docker cp "$id:/kmstool_enclave_cli" app/ && docker cp "$id:/usr/lib64/libnsm.so" app/ \
    || { res "AWS enclave tool built" FAIL "tool not found in the built image"; exit 0; }
  docker rm "$id"
  res "AWS enclave tool built" PASS "source commit $(cat sdk-commit.txt)"

  cp stage3enclave app/
  cat > app/Dockerfile <<'DOCKER'
FROM public.ecr.aws/amazonlinux/amazonlinux:2
COPY kmstool_enclave_cli libnsm.so stage3enclave /app/
ENV LD_LIBRARY_PATH=/app
CMD ["/app/stage3enclave", "serve"]
DOCKER
  cp -r app appb
  echo "a different image" > appb/marker
  echo 'COPY marker /app/marker' >> appb/Dockerfile
  docker build -t qg-stage3-a app && docker build -t qg-stage3-b appb \
    && nitro-cli build-enclave --docker-uri qg-stage3-a:latest --output-file a.eif > a.json \
    && nitro-cli build-enclave --docker-uri qg-stage3-b:latest --output-file b.eif > b.json \
    || { res "Two enclave images built" FAIL "see build.log in the bucket"; exit 0; }
  # Set the enclave's processor and memory aside only now, so that the
  # builds above had both of the server's processors.
  sed -i 's/^memory_mib:.*/memory_mib: 2048/; s/^cpu_count:.*/cpu_count: 1/' /etc/nitro_enclaves/allocator.yaml
  systemctl enable --now nitro-enclaves-allocator.service || { res "Enclave memory set aside" FAIL "allocator did not start"; exit 0; }
  A=$(jq -r .Measurements.PCR0 a.json); B=$(jq -r .Measurements.PCR0 b.json)
  if [ ${#A} -eq 96 ] && [ "$A" != "$B" ]; then
    res "Two enclave images built, with different measurements" PASS
    echo "MEASUREMENT|$A" >> "$OUT"
  else
    res "Two enclave images built, with different measurements" FAIL "got '$A' and '$B'"
  fi
  ;;

test)
  start_proxy
  if aws kms generate-data-key-pair-without-plaintext --key-id "$KEY_ID" --key-pair-spec ECC_NIST_P256 --region "$REGION" > pair.json; then
    jq -r .PrivateKeyCiphertextBlob pair.json > pair.blob
    jq -r .PublicKey pair.json > pair.pub
    aws s3 cp pair.pub "s3://$BUCKET/out/pair.pub" --region "$REGION"
    res "The server can make a key pair that is never returned in the clear" PASS
  else
    res "The server can make a key pair that is never returned in the clear" FAIL "see test.log"; exit 0
  fi

  if aws kms decrypt --key-id "$KEY_ID" --ciphertext-blob "$(cat pair.blob)" --region "$REGION" > /dev/null 2> e.txt; then
    res "Outside the enclave, the server cannot decrypt the key pair" FAIL "AWS allowed it"
  elif grep -q AccessDenied e.txt; then
    res "Outside the enclave, the server cannot decrypt the key pair" PASS
  else
    res "Outside the enclave, the server cannot decrypt the key pair" FAIL "$(head -c 200 e.txt | tr '\n|' '  ')"
  fi

  A_OK=0
  if ask a.eif && [ -s token.txt ]; then
    A_OK=1
    res "The measured image gets the key and signs a token with it" PASS
  else
    res "The measured image gets the key and signs a token with it" FAIL "$(tail -c 300 ask.err | tr '\n|' '  ')"
  fi
  res "Randomness source inside the enclave" INFO "$(grep RANDOMNESS ask.err | head -1 | tr '|' ' ')"

  # A refusal below means something only if the measured image got the key:
  # otherwise the same failure would explain both (found live, 2026-12-19).
  refused_elsewhere() {
    if [ "$A_OK" -ne 1 ]; then
      res "$1" FAIL "inconclusive: the measured image did not get the key either"
    elif [ "$2" -ne 0 ] && grep -qi "key service did not release" ask.err; then
      res "$1" PASS "$(tail -c 160 ask.err | tr '\n|' '  ')"
    else
      res "$1" FAIL "status $2: $(tail -c 300 ask.err | tr '\n|' '  ')"
    fi
  }
  ask b.eif; rc=$?
  refused_elsewhere "A different image does not get the key" $rc
  ask a.eif --debug-mode; rc=$?
  refused_elsewhere "The measured image in debug mode does not get the key" $rc
  ;;

token)
  start_proxy
  if ask a.eif && [ -s token.txt ]; then
    aws s3 cp token.txt "s3://$BUCKET/out/token.txt" --region "$REGION"
    res "Token minted inside the enclave" PASS
  else
    res "Token minted inside the enclave" FAIL "$(tail -c 300 ask.err | tr '\n|' '  ')"
  fi
  ;;

*)
  res "Unknown phase $PHASE" FAIL
  ;;
esac
