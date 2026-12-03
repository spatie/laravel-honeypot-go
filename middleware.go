package honeypot

import (
	"bytes"
	"encoding/json/v2"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strings"

	"go.laravel.com/event"
	"go.laravel.com/web"
)

// SpamDetectedEvent is dispatched before the responder. Request is only valid
// during this request. Do not serialize or log its body, cookies or tokens.
type SpamDetectedEvent struct {
	Request *web.Request
	Reason  error
}

// AtDispatch keeps listeners before the responder, even inside a transaction.
func (SpamDetectedEvent) AtDispatch() bool { return true }

// ProtectAgainstSpam checks POST submissions using the installed service.
// Keep normal CSRF, session and request-limit middleware in place.
type ProtectAgainstSpam struct{}

// Handle dispatches spam events and invokes the configured responder.
func (ProtectAgainstSpam) Handle(r *web.Request, next web.Next) *web.Response {
	s := From(r)
	if r.Method != http.MethodPost || !s.config.Enabled {
		return next(r)
	}
	fields, err := requestFields(r)
	if err == nil {
		err = s.Check(r, fields)
	}
	if err == nil {
		return next(r)
	}
	if !errors.Is(err, ErrSpam) {
		return web.Fail(err)
	}
	if err := event.Dispatch(r, SpamDetectedEvent{Request: r, Reason: err}); err != nil {
		return web.Fail(err)
	}
	if s.config.Responder != nil {
		return s.config.Responder(r, next)
	}
	return web.Text("")
}

func requestFields(r *web.Request) (map[string]any, error) {
	if err := r.ParseInput(); err != nil {
		return nil, err
	}
	mediaType, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if mediaType == "multipart/form-data" {
		return r.Bind[map[string]any]()
	}
	if mediaType != "application/x-www-form-urlencoded" && mediaType != "application/json" && !strings.HasSuffix(mediaType, "+json") {
		if r.Body == nil || r.Body == http.NoBody {
			return map[string]any{}, nil
		}
		return nil, &web.Error{Status: http.StatusUnsupportedMediaType, Message: "Expected form or JSON input."}
	}
	if r.Body == nil {
		return map[string]any{}, nil
	}
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		return nil, err
	}
	r.Body = io.NopCloser(bytes.NewReader(raw))
	if mediaType == "application/x-www-form-urlencoded" {
		values, err := url.ParseQuery(string(raw))
		if err != nil {
			return nil, &web.Error{Status: http.StatusBadRequest, Message: "Invalid form input.", Err: err}
		}
		fields := make(map[string]any, len(values))
		for key, values := range values {
			if len(values) == 1 {
				fields[key] = values[0]
			} else {
				fields[key] = values
			}
		}
		return fields, nil
	}
	fields := map[string]any{}
	if len(bytes.TrimSpace(raw)) == 0 {
		return fields, nil
	}
	if err := json.Unmarshal(raw, &fields); err != nil || fields == nil {
		return nil, &web.Error{Status: http.StatusBadRequest, Message: "Expected a JSON object.", Err: err}
	}
	return fields, nil
}

var _ web.Middleware = ProtectAgainstSpam{}
