# The checker's enclave image. Everything in it is covered by the image's
# measurement, which the signing key's policy names. Changing any file
# here, the settings included, gives a different measurement, and the key
# service will not release the key to it.
#
# Build context: a directory holding
#   checker              the program, built for the server's processor
#   trust.json           the settings (verifier keys, production gate, role)
#   kmstool_enclave_cli  AWS's enclave tool, built from AWS's source at a
#   libnsm.so            pinned commit (the setup program does this)
#
# Pin the base image by digest before any use that matters. A tag can move.
FROM public.ecr.aws/amazonlinux/amazonlinux:2
COPY kmstool_enclave_cli libnsm.so checker trust.json /app/
ENV LD_LIBRARY_PATH=/app
CMD ["/app/checker"]
