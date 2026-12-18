#!/bin/sh
# The container has no network. This bridge is its only route: loopback :8898 -> the host's v4
# recording proxy through the mounted unix socket. Tools find it through HTTP(S)_PROXY.
socat TCP-LISTEN:8898,bind=127.0.0.1,fork,reuseaddr UNIX-CONNECT:/run/v4/proxy.sock &
exec "$@"
