# requests

An HTTP and HTTPS client for [Kurz](https://kurz-lang.github.io/kurz/), modeled after Python's `requests` library.

```
kurz install requests
```

```kurz
use requests

# Simple GET with query parameters and headers
res := get("https://httpbin.org/get", params = {lang = "kurz"}, headers = {"X-Demo" = "1"})
print(res.status, res.ok, res.elapsed_ms)
print(res.header("content-type"))

# POST JSON
created := post("https://httpbin.org/post", json_body = "\{\"name\":\"Ana\"}")
created.raise_for_status()

# Reusable session with base URL, cookies, headers and auth
s := new_session("https://api.example.com", headers = {"X-App" = "demo"})
s.set_bearer_auth("my-token")
me := s.get("/me")
print(me.text)
```

## What it includes

| Function / Method | What it does |
|---|---|
| `get(url, ...)`, `post(...)`, `put(...)`, `patch(...)`, `delete(...)`, `head(...)`, `options(...)`, `request(method, url, ...)` | Send HTTP or HTTPS requests |
| `download(url, path, ...)` | Downloads a URL directly to a file |
| `upload(url, field, filename, file_path, content_type, fields, ...)` | Uploads a file with `multipart/form-data` |
| `new_session(base_url, headers, timeout)` | Creates a reusable `Session` with persistent headers, cookies, auth and base URL |
| `session.set_header(name, value)`, `.set_cookie(name, value)`, `.clear_cookies()`, `.set_basic_auth(user, pass)`, `.set_bearer_auth(token)` | Configure session defaults |
| `basic_auth(user, pass)`, `bearer_auth(token)` | Build `Authorization` header values |
| `url_encode(text, plus_for_space)`, `url_decode(text, plus_for_space)`, `build_query(params)`, `build_url(base, params)` | URL and query string helpers |
| `reason_phrase(status)` | Standard HTTP reason phrase for status codes |

### `HttpResponse`

| Field / Method | What it gives |
|---|---|
| `.status`, `.reason`, `.ok` | HTTP status code, reason phrase, and `true` for 2xx–3xx |
| `.text`, `.body_length`, `.bytes()` | Response body as text, length in bytes, or raw `[int]` bytes (`0..255`) |
| `.headers`, `.header(name, fallback)`, `.content_type()`, `.is_json()`, `.is_redirect()` | Lowercase header map and helpers |
| `.cookies` | Cookies parsed from `Set-Cookie` headers |
| `.url`, `.elapsed_ms` | Final URL after redirects and request duration in ms |
| `.raise_for_status()` | Fails with a descriptive error when `status >= 400` |
| `.save(path)` | Writes the last response body straight to disk |

## How it works

- **`http://`** uses a built-in pure C HTTP/1.1 client over POSIX sockets (macOS/Linux) and Winsock2 (Windows) with connect/read timeouts, chunked transfer decoding, binary bodies, and redirect following (`301`/`302`/`303`/`307`/`308`).
- **`https://`** loads `libcurl` dynamically via `dlopen` on macOS/Linux (zero link-time dependencies) and uses built-in **WinHTTP** on Windows.
- Tests run completely offline against a small embedded C loopback server on `127.0.0.1`.

## Tests

```
kurz test requests.kurz
```
