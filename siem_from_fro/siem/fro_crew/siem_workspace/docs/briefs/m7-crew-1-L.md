# M7-L — nginx: stop logging webhook tokens (crew-1)
Approved: your M7-R finding #1. In deploy/nginx/nginx.conf add the http-level `log_format hook` that writes `/hook/...` instead of the
URI (no $request, no $request_uri, no $args, no $http_referer) and `access_log /dev/stdout hook;` inside `location /hook/`.
Also check: the error_log level cannot echo the request line with the token for hook requests at the configured level (if it can, say
so; don't over-engineer). Keep everything else unchanged. Files you own: deploy/nginx/nginx.conf only.
Verify offline as far as you can: `docker run` is unavailable to you, so reason it through and show the final diff; Fro runs nginx -t
and the live check once docker is back. Debrief: diff summary + skipped/risk lines. Short.
