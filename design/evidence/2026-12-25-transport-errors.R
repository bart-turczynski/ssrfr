# What curl says of a transfer that failed, behind the `errors` of
# ssrf_fetch_private() (#29): the class of its error and the text beside it, for
# certificates and answers that end as `tls-failed` or `protocol-error`.
#
# This drives curl alone (no ssrfr), against servers on 127.0.0.1. Every name
# ends in .invalid and is pinned with connect_to, and every certificate is made
# here and thrown away. Words that the server chose hold SERVER-, and each
# request has a path and a query that hold REQUEST-, so the output shows what a
# message can repeat.
#
#   Rscript --vanilla design/evidence/2026-12-25-transport-errors.R
#
# Needs curl, callr, processx and the openssl command-line tool. Captured
# output: 2026-12-25-transport-errors.txt.

v <- curl::curl_version()
cat(
  "R ", as.character(getRversion()), ", curl ",
  as.character(utils::packageVersion("curl")), ", libcurl ", v$version, ", ",
  v$ssl_version, ", ", utils::sessionInfo()$running, ", ", R.version$arch,
  "\n",
  sep = ""
)

certs <- tempfile("certs-")
dir.create(certs)
make <- "
set -eu
newkey() { openssl genrsa -out \"$1.key\" 2048; }
cat > ca.cnf <<'C'
[ca]
default_ca = d
[d]
dir = .
database = ./index.txt
serial = ./serial
new_certs_dir = .
default_md = sha256
policy = p
unique_subject = no
copy_extensions = none
[p]
commonName = supplied
C
: > index.txt
echo 1000 > serial
leaf() { printf 'basicConstraints = CA:FALSE\\n' > \"$1.ext\"; }
named() { leaf \"$1\"; printf 'subjectAltName = DNS:%s\\n' \"$2\" >> \"$1.ext\"; }
authority='basicConstraints = critical,CA:TRUE'
signing='keyUsage = critical,keyCertSign,cRLSign'
csr() { openssl req -new -key \"$1.key\" -subj \"/CN=$2\" -out \"$1.csr\"; }
sign() {
  openssl ca -batch -notext -config ca.cnf -cert \"$2.crt\" -keyfile \"$2.key\" \\
    -in \"$1.csr\" -out \"$1.crt\" -extfile \"$1.ext\" -startdate \"$3\" -enddate \"$4\"
}
newkey root
openssl req -x509 -new -key root.key -days 3650 -subj '/CN=probe root' \\
  -addext \"$authority\" -addext \"$signing\" -out root.crt
newkey inter; csr inter 'probe intermediate'
printf '%s\\n%s\\nsubjectKeyIdentifier = hash\\n' \"$authority\" \"$signing\" > inter.ext
from=20250101000000Z; to=20400101000000Z
sign inter root $from $to
for x in good expired future missing; do
  newkey $x; csr $x $x.example.invalid; named $x $x.example.invalid
done
sign good root $from $to
sign expired root 20240101000000Z 20250101000000Z
sign future root 20390101000000Z $to
sign missing inter $from $to
newkey wrong; csr wrong SERVER-NAME; named wrong other.example.invalid
sign wrong root $from $to
newkey cnonly; csr cnonly SERVER-NAME; leaf cnonly
sign cnonly root $from $to
newkey self
openssl req -x509 -new -key self.key -days 3650 -subj /CN=self.example.invalid \\
  -addext 'subjectAltName = DNS:self.example.invalid' -out self.crt
"
writeLines(make, file.path(certs, "make.sh"))
made <- processx::run(
  "sh",
  "make.sh",
  wd = certs,
  error_on_status = FALSE
)
if (made$status != 0) {
  stop("the certificates could not be made:\n", made$stderr)
}
cert <- function(x) file.path(certs, x)

free_port <- function() {
  for (port in sample(20000:40000, 50)) {
    s <- tryCatch(serverSocket(port), error = function(e) NULL)
    if (!is.null(s)) {
      close(s)
      return(port)
    }
  }
  stop("no free port")
}

messages <- character()
fetch <- function(label, scheme, host, port, ...) {
  out <- new.env()
  pool <- curl::new_pool()
  h <- curl::new_handle()
  curl::handle_setopt(
    h,
    url = sprintf("%s://%s:%d/REQUEST-PATH?q=REQUEST-QUERY", scheme, host, port),
    connect_to = paste0(host, "::127.0.0.1:"),
    timeout = 20,
    cainfo = cert("root.crt"),
    proxy = "",
    ...
  )
  curl::multi_add(
    h,
    done = function(r) out$status <- r$status_code,
    fail = function(e) out$fail <- e,
    pool = pool
  )
  curl::multi_run(pool = pool)
  cat("\n", label, "\n", sep = "")
  if (is.null(out$fail)) {
    cat("  status ", out$status, "\n", sep = "")
    return(invisible())
  }
  text <- as.character(unclass(out$fail))
  messages <<- c(messages, text)
  cat("  ", class(out$fail)[[1L]], "\n", sep = "")
  cat(paste0("  | ", strsplit(text, "\n", fixed = TRUE)[[1L]], "\n"), sep = "")
}

# A TLS server that shows certificate `x`, asked for `host`.
tls <- function(label, x, host, args = character()) {
  port <- free_port()
  server <- processx::process$new(
    "openssl",
    c(
      "s_server", "-accept", port, "-quiet", "-www",
      "-cert", cert(paste0(x, ".crt")), "-key", cert(paste0(x, ".key")), args
    )
  )
  on.exit(server$kill())
  for (i in 1:100) {
    s <- tryCatch(
      suppressWarnings(socketConnection("127.0.0.1", port, open = "r+b")),
      error = function(e) NULL
    )
    if (!is.null(s)) {
      close(s)
      break
    }
    Sys.sleep(0.1)
  }
  fetch(label, "https", host, port)
}

tls("a valid certificate", "good", "good.example.invalid")
tls("an expired certificate", "expired", "expired.example.invalid")
tls("one that is not valid yet", "future", "future.example.invalid")
tls("one for another host", "wrong", "wanted.example.invalid")
tls("one with only a common name", "cnonly", "wanted.example.invalid")
tls("a self-signed one", "self", "self.example.invalid")
tls("one whose issuer is not sent", "missing", "missing.example.invalid")
tls(
  "a server that wants a client certificate",
  "good",
  "good.example.invalid",
  c("-Verify", "1", "-verify_return_error")
)

# A server that reads the request and writes `bytes`.
answer <- function(label, bytes, scheme = "http") {
  port <- free_port()
  up <- tempfile()
  server <- callr::r_bg(
    function(port, bytes, up, tls) {
      s <- serverSocket(port)
      file.create(up)
      con <- socketAccept(s, blocking = TRUE, open = "r+b", timeout = 20)
      if (tls) {
        readBin(con, "raw", 50L)
      } else {
        while (nzchar(readLines(con, 1L))) NULL
      }
      writeBin(bytes, con)
      Sys.sleep(0.2)
      close(con)
      close(s)
    },
    list(port, bytes, up, scheme == "https")
  )
  on.exit(server$kill())
  while (!file.exists(up) && server$is_alive()) {
    Sys.sleep(0.05)
  }
  fetch(label, scheme, "raw.example.invalid", port)
}
wire <- function(...) charToRaw(paste0(..., "\r\n"))
ok <- "HTTP/1.1 200 OK\r\n"

answer("plain text on a TLS port", wire("HTTP/1.1 400 SERVER-TEXT\r\n"), "https")
answer("a connection closed without an answer", raw())
answer("an answer that is not HTTP", wire("SERVER-TEXT\r\n"))
answer("an unknown version of HTTP", wire("HTTP/9.7 200 SERVER-TEXT\r\n"))
answer("a header line without a colon", wire(ok, "SERVER-TEXT\r\n"))
answer(
  "a body shorter than announced",
  wire(ok, "Content-Length: 50\r\n\r\nSERVER-TEXT")
)
answer("a length that is no number", wire(ok, "Content-Length: SERVER-TEXT\r\n"))
answer(
  "a chunk size that is no number",
  wire(ok, "Transfer-Encoding: chunked\r\n\r\nSERVER-TEXT")
)
answer(
  "an unknown transfer coding",
  wire(ok, "Transfer-Encoding: SERVER-TEXT\r\n\r\nabc")
)

cat(
  "\nof ", length(messages), " messages, ",
  sum(grepl("SERVER-", messages, fixed = TRUE)), " repeat the server's words, ",
  sum(grepl("REQUEST-", messages, fixed = TRUE)), " the path or the query\n",
  sep = ""
)
unlink(certs, recursive = TRUE)
