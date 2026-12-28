package vpndetection

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"os"
	"strings"

	"github.com/vpndetection-io/sdk-go/v6/internal/api"
)

// DatabaseAPI is the database downloads, which need a key carrying the
// db.download scope. Every organization can download Tor IP, Relay IP and Relay
// Provider from the start, and the others need a license.
type DatabaseAPI struct {
	api      *api.ClientWithResponses
	transfer *http.Client
	retries  int
}

// List is every database family, each with a Standing that says whether your
// organization is licensed for it. A license covers a family, while a download
// names one of its versions, so the IDs Download and Checksums take come from
// Database.Versions.
func (d *DatabaseAPI) List(ctx context.Context) ([]Database, error) {
	return withRetry(ctx, d.retries, func() ([]Database, error) {
		answer, err := decodeAnswer[databaseList](d.api.ListDatabases(ctx))
		if err != nil {
			return nil, err
		}
		return answer.Databases, nil
	})
}

// Metadata is what is inside one dataset: schema, samples, row count and sizes.
// It carries `updated` and `entries` without downloading anything, so poll it
// to decide whether today's build is worth fetching.
func (d *DatabaseAPI) Metadata(ctx context.Context, id string) (*DatabaseMetadata, error) {
	return withRetry(ctx, d.retries, func() (*DatabaseMetadata, error) {
		return decodeAnswer[DatabaseMetadata](d.api.DatabaseMetadata(ctx, &api.DatabaseMetadataParams{ID: id}))
	})
}

// Checksums are the digests of one published file, for verifying a download.
func (d *DatabaseAPI) Checksums(ctx context.Context, id string, format Format) (*Checksums, error) {
	if err := checkFormat(format); err != nil {
		return nil, err
	}
	return withRetry(ctx, d.retries, func() (*Checksums, error) {
		answer, err := decodeAnswer[checksumsAnswer](d.api.DatabaseChecksum(ctx, &api.DatabaseChecksumParams{
			ID:     id,
			Format: api.DatabaseFormat(format),
		}))
		if err != nil {
			return nil, err
		}
		sums := answer.Checksums
		return &Checksums{
			MD5:    sums.Md5,
			SHA1:   sums.Sha1,
			SHA256: sums.Sha256,
			SHA512: sums.Sha512,
		}, nil
	})
}

// Downloads is your organization's recent download attempts, newest first. A
// limit of zero or less takes the API's own default.
func (d *DatabaseAPI) Downloads(ctx context.Context, limit int) ([]Download, error) {
	return withRetry(ctx, d.retries, func() ([]Download, error) {
		params := &api.ListDownloadsParams{}
		if limit > 0 {
			params.Limit = &limit
		}
		answer, err := decodeAnswer[downloadList](d.api.ListDownloads(ctx, params))
		if err != nil {
			return nil, err
		}
		return answer.Downloads, nil
	})
}

// The envelopes three answers arrive in, as the generated client declares them.
type (
	databaseList struct {
		Databases []Database `json:"databases"`
	}
	downloadList struct {
		Downloads []Download `json:"downloads"`
	}
	checksumsAnswer struct {
		Checksums api.DBChecksums `json:"checksums"`
		Format    string          `json:"format"`
		ID        string          `json:"id"`
	}
)

// DownloadURL is the time-limited URL for one dataset file.
//
// The API answers 302 to object storage. The URL is returned rather than the
// bytes so the caller decides how to transfer a file that routinely runs to
// gigabytes; the link authorizes the START of a transfer, so one already
// running is not interrupted when it lapses.
func (d *DatabaseAPI) DownloadURL(ctx context.Context, id string, format Format) (string, error) {
	return d.downloadURL(ctx, id, format, nil)
}

func (d *DatabaseAPI) downloadURL(
	ctx context.Context, id string, format Format, build *string,
) (string, error) {
	if err := checkFormat(format); err != nil {
		return "", err
	}
	ctx = withoutRedirects(ctx)
	return withRetry(ctx, d.retries, func() (string, error) {
		res, err := d.api.DownloadDatabase(ctx, &api.DownloadDatabaseParams{
			ID:     id,
			Format: api.DatabaseFormat(format),
			Build:  build,
		})
		if err != nil {
			return "", errorFromTransport(withoutLink(err, ""))
		}
		body, err := readBody(res)
		if err != nil {
			return "", err
		}
		// A 2xx is not the redirect this call returns: through v5.5.2 it was a
		// bad_request sent once. Any other status is classified before its body
		// is read, so a proxy's JSON-labeled HTML 401 is not a decoding failure.
		switch {
		case res.StatusCode >= 200 && res.StatusCode <= 299:
			return "", unreadable(res.StatusCode, "the API answered with no redirect to the file")
		case res.StatusCode != http.StatusFound:
			return "", errorFromResponse(res.StatusCode, res.Header, body)
		}
		location := res.Header.Get("Location")
		if location == "" {
			return "", unreadable(res.StatusCode, "redirect carried no Location header")
		}
		if !wholeURL(location) {
			return "", unreadable(res.StatusCode, "redirect carried no whole http(s) URL in its Location header")
		}
		return location, nil
	})
}

// wholeURL reports whether link names an http or https scheme and a host. A
// relative or scheme-less one means something only to whoever resolves it, which
// a caller handed the link cannot.
func wholeURL(link string) bool {
	parsed, err := url.Parse(link)
	return err == nil && (parsed.Scheme == "http" || parsed.Scheme == "https") && parsed.Hostname() != ""
}

// Download streams one dataset file into dst and returns the bytes written.
//
// Nothing beyond a single chunk is ever held in memory, whatever the dataset
// weighs. The transfer takes its deadline from ctx rather than from the HTTP
// client's Timeout, which would cap the whole body: 30 seconds is a sane bound
// on a lookup and the wrong one on a gigabyte.
//
// A failure DURING the transfer is returned as it happened rather than wrapped
// in an *Error: a reset socket and a full disk are different problems, and only
// one of them is ours.
func (d *DatabaseAPI) Download(
	ctx context.Context, id string, format Format, dst io.Writer,
) (int64, error) {
	return d.download(ctx, id, format, dst, nil)
}

func (d *DatabaseAPI) download(
	ctx context.Context, id string, format Format, dst io.Writer, build *string,
) (int64, error) {
	res, err := d.fetchFile(ctx, id, format, build)
	if err != nil {
		return 0, err
	}
	defer res.Body.Close()
	return io.Copy(dst, res.Body)
}

// DownloadFile writes one dataset file to path and returns the bytes written.
//
// The bytes land in a neighboring .part file that is renamed on completion, so
// a transfer that dies half way leaves no truncated file that reads as a whole
// dataset. Otherwise identical to Download.
func (d *DatabaseAPI) DownloadFile(
	ctx context.Context, id string, format Format, path string,
) (int64, error) {
	return d.downloadFile(ctx, id, format, path, nil)
}

func (d *DatabaseAPI) downloadFile(
	ctx context.Context, id string, format Format, path string, build *string,
) (int64, error) {
	res, err := d.fetchFile(ctx, id, format, build)
	if err != nil {
		return 0, err
	}
	defer res.Body.Close()

	partial := path + ".part"
	file, err := os.Create(partial)
	if err != nil {
		return 0, err
	}
	written, err := io.Copy(file, res.Body)
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	if err == nil {
		err = os.Rename(partial, path)
	}
	if err != nil {
		_ = os.Remove(partial)
		return written, err
	}
	return written, nil
}

// DownloadBytes downloads one dataset file and hands back its bytes.
//
// This holds the ENTIRE file in memory, and files run from small to several
// gigabytes, so check a file's size with Metadata first, or use Download or
// DownloadFile for anything you have not measured.
func (d *DatabaseAPI) DownloadBytes(ctx context.Context, id string, format Format) ([]byte, error) {
	return d.downloadBytes(ctx, id, format, nil)
}

func (d *DatabaseAPI) downloadBytes(
	ctx context.Context, id string, format Format, build *string,
) ([]byte, error) {
	res, err := d.fetchFile(ctx, id, format, build)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.ContentLength < 0 {
		return io.ReadAll(res.Body)
	}
	return readDeclared(res.Body, res.ContentLength, maxPrealloc)
}

const (
	// The most DownloadBytes allocates up front from a declared Content-Length.
	maxPrealloc = 64 << 20
	// What a full buffer grows by, at most, past what has arrived.
	growFactor = 8
)

// readDeclared reads a body of the length its server declared into one buffer of
// exactly that length, so a dataset is held once: io.ReadAll's last grow alone
// costs twice the file, and a Buffer sized to the length grows again before it
// sees the end when a body hands over its last bytes and its end in two reads,
// as HTTP/2 does.
//
// The length is the server's word, so the first allocation stops at prealloc:
// make([]byte, 1<<62) panicked with "makeslice: len out of range", and a length
// the machine cannot hold is a fatal out of memory that nothing recovers. A
// buffer that fills grows to the declared length, by at most growFactor times
// what has arrived, so a length the server cannot back costs a bounded
// allocation.
func readDeclared(body io.Reader, declared, prealloc int64) ([]byte, error) {
	if declared > math.MaxInt {
		return nil, fmt.Errorf("vpndetection: a %d byte download is past what this platform can hold", declared)
	}
	buf := make([]byte, 0, min(declared, prealloc))
	for int64(len(buf)) < declared {
		if len(buf) == cap(buf) {
			grown := make([]byte, len(buf), grownCapacity(len(buf), declared))
			copy(grown, buf)
			buf = grown
		}
		n, err := body.Read(buf[len(buf):cap(buf)])
		buf = buf[:len(buf)+n]
		if err != nil && int64(len(buf)) < declared {
			if err == io.EOF {
				err = io.ErrUnexpectedEOF
			}
			return nil, err
		}
	}
	// A body that goes on past its length is not the object that was declared.
	var extra [1]byte
	if n, err := io.ReadFull(body, extra[:]); n > 0 {
		return nil, io.ErrUnexpectedEOF
	} else if err != io.EOF {
		return nil, err
	}
	return buf, nil
}

func grownCapacity(arrived int, declared int64) int64 {
	return min(declared, int64(arrived)*growFactor)
}

// A download link's query is a signature, a credential while it lasts, and an
// error's text ends up in logs. net/http puts the whole URL in the error it
// returns, and quotes a Location header it cannot parse, so the error names the
// host alone. A transport of the app's own may quote the link too.
func withoutLink(err error, link string) error {
	var failed *url.Error
	if !errors.As(err, &failed) {
		return err
	}
	host := ""
	if parsed, parseErr := url.Parse(failed.URL); parseErr == nil && parsed.Host != "" {
		host = parsed.Scheme + "://" + parsed.Host
	}
	cause := failed.Err
	switch text := cause.Error(); {
	case strings.HasPrefix(text, "failed to parse Location header"):
		cause = errors.New("failed to parse the redirect's Location header")
	// A response header net/http cannot read is quoted whole in its error, and
	// the link travels in one.
	case strings.Contains(text, "malformed MIME header"), quotesQuery(text, link), quotesQuery(text, failed.URL):
		cause = hiddenCause{cause}
	}
	return &url.Error{Op: failed.Op, URL: host, Err: cause}
}

func quotesQuery(text, link string) bool {
	_, query, _ := strings.Cut(link, "?")
	return query != "" && strings.Contains(text, query)
}

// hiddenCause keeps what a cause is, for errors.Is and a timeout check, and none
// of what it says.
type hiddenCause struct{ cause error }

func (h hiddenCause) Error() string {
	return "the transport failed, and its error is left out since it held the download link"
}

func (h hiddenCause) Is(target error) bool { return errors.Is(h.cause, target) }

func (h hiddenCause) Timeout() bool {
	var timed interface{ Timeout() bool }
	return errors.As(h.cause, &timed) && timed.Timeout()
}

// The 302 is followed as a SECOND, unauthenticated request rather than by
// loosening the redirect guard: the presigned URL authorizes itself, so
// forwarding the API key would hand a credential to a host with no business
// holding it. The key rides a request editor on the generated client, which
// this request does not go through.
func (d *DatabaseAPI) fetchFile(
	ctx context.Context, id string, format Format, build *string,
) (*http.Response, error) {
	link, err := d.downloadURL(ctx, id, format, build)
	if err != nil {
		return nil, err
	}
	return withRetry(ctx, d.retries, func() (*http.Response, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, link, nil)
		if err != nil {
			return nil, errorFromTransport(withoutLink(err, link))
		}
		req.Header.Set("User-Agent", userAgent())
		res, err := d.transfer.Do(req)
		if err != nil {
			return nil, errorFromTransport(withoutLink(err, link))
		}
		if res.StatusCode != http.StatusOK {
			// Left unread: the status is what separates a lapsed link from a
			// refused one, and nothing bounds the size of an error body.
			res.Body.Close()
			failure := errorFromResponse(res.StatusCode, res.Header, nil)
			failure.Message = fmt.Sprintf(
				"object storage refused the download link with status %d", res.StatusCode)
			return nil, failure
		}
		return res, nil
	})
}

// AtBuild is the four download calls for one build of each dataset, by the
// name a database.updated webhook gives it, so the file is the one whose sha256
// the webhook carries; DatabaseAPI's own fetch the build that is live. A build
// is kept 7 days, and one pruned since is a bad_request *Error with status 410,
// sent once.
func (d *DatabaseAPI) AtBuild(name string) *BuildDownloads {
	return &BuildDownloads{db: d, build: name}
}

// BuildDownloads downloads the build AtBuild named, with the same four methods
// and signatures as DatabaseAPI.
type BuildDownloads struct {
	db    *DatabaseAPI
	build string
}

// DownloadURL is DatabaseAPI.DownloadURL for this build.
func (b *BuildDownloads) DownloadURL(ctx context.Context, id string, format Format) (string, error) {
	return b.db.downloadURL(ctx, id, format, &b.build)
}

// Download is DatabaseAPI.Download for this build.
func (b *BuildDownloads) Download(
	ctx context.Context, id string, format Format, dst io.Writer,
) (int64, error) {
	return b.db.download(ctx, id, format, dst, &b.build)
}

// DownloadFile is DatabaseAPI.DownloadFile for this build.
func (b *BuildDownloads) DownloadFile(
	ctx context.Context, id string, format Format, path string,
) (int64, error) {
	return b.db.downloadFile(ctx, id, format, path, &b.build)
}

// DownloadBytes is DatabaseAPI.DownloadBytes for this build.
func (b *BuildDownloads) DownloadBytes(ctx context.Context, id string, format Format) ([]byte, error) {
	return b.db.downloadBytes(ctx, id, format, &b.build)
}

// Format is a format a dataset is published in. Not every dataset is built in
// every format: the _provider catalogs are keyed by provider ID rather than
// by IP range, so no MMDB exists for them.
type Format string

const (
	FormatCSVGZ Format = "csvgz"
	FormatMMDB  Format = "mmdb"
)

// Valid reports whether f is a format the API publishes.
//
// Format is a defined string type, so Format("zip") compiles: the constants
// above document the vocabulary without closing it. Callers taking a format
// from a flag, a config file or a model should check it here.
func (f Format) Valid() bool {
	return f == FormatCSVGZ || f == FormatMMDB
}

// Rejects a format the API does not publish before the network sees it.
//
// Without this the call costs a round trip and returns a 400 whose message
// names nothing the caller can act on. Ruby, PHP, Python, Java and Perl all
// reject locally; this is Go catching up.
func checkFormat(f Format) error {
	if f.Valid() {
		return nil
	}
	return &Error{
		Kind: KindBadRequest,
		Message: fmt.Sprintf("invalid format %q; must be one of %q, %q",
			string(f), string(FormatCSVGZ), string(FormatMMDB)),
	}
}

// Checksums of one published dataset file. An answer without all four is
// refused.
type Checksums struct {
	MD5    string `json:"md5,omitempty"`
	SHA1   string `json:"sha1,omitempty"`
	SHA256 string `json:"sha256,omitempty"`
	SHA512 string `json:"sha512,omitempty"`
}

// The dataset shapes, re-exported so a consumer never has to name an internal
// package.
type (
	Database               = api.Database
	DatabaseFormatSize     = api.DatabaseFormatSize
	DatabaseMetadata       = api.DatabaseMetadata
	DatabaseMetadataColumn = api.DatabaseMetadataColumn
	Download               = api.Download
	// DatabaseVersion is one published version of a licensed family. Its ID is
	// what the download and checksum calls take.
	DatabaseVersion = api.DatabaseVersion
	// LicenseType is what a license permits you to do with the data. Null on
	// the wire for a family you hold no license for, which /list now returns.
	//
	// The generated enum carries a LessThanNil variant, because `null` has to
	// be an enum member in the spec for hey-api to type the field nullable at
	// all. It is deliberately NOT re-exported below: it is a spelling of
	// absence, not a license type.
	LicenseType = api.DatabaseLicenseType
	// Standing is where a license stands: live, lapsed, or never bought.
	Standing = api.Standing
	// SampleFormat is a format an evaluation sample is published in.
	SampleFormat = api.DatabaseFormat
	// DownloadOutcome is how one download attempt ended.
	DownloadOutcome = api.DownloadOutcome
)

const (
	LicenseTypeEvaluation   = api.Evaluation
	LicenseTypeStandard     = api.Standard
	LicenseTypeRedistribute = api.Redistribute
)

const (
	StandingExpired    = api.StandingExpired
	StandingLicensed   = api.StandingLicensed
	StandingUnlicensed = api.StandingUnlicensed
)

const (
	DownloadOutcomeOK           = api.DownloadOutcomeOk
	DownloadOutcomeUnauthorized = api.DownloadOutcomeUnauthorized
	DownloadOutcomeDenied       = api.DownloadOutcomeDenied
	DownloadOutcomeExpired      = api.DownloadOutcomeExpired
	DownloadOutcomeUnknown      = api.DownloadOutcomeUnknown
	DownloadOutcomeUnavailable  = api.DownloadOutcomeUnavailable
)
