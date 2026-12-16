// Copyright 2019 free5GC.org
//
// SPDX-License-Identifier: Apache-2.0
//

package notifyevent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/omec-project/openapi/v2/models"
	"github.com/omec-project/pcf/logger"
)

const SendSMpolicyUpdateNotifyEventName = "SendSMpolicyUpdateNotify"

const sendSMPolicyUpdateNotifyTimeout = 10 * time.Second

var sendSMPolicyUpdateNotifyHTTPClient = &http.Client{Timeout: sendSMPolicyUpdateNotifyTimeout}

type SendSMpolicyUpdateNotifyEvent struct {
	request *models.SmPolicyNotification
	uri     string
}

// Handle processes the SM policy update notification event.
func (e SendSMpolicyUpdateNotifyEvent) Handle() {
	logger.NotifyEventLog.Infoln("handle SendSMpolicyUpdateNotifyEvent")
	if err := SendSMPolicyUpdateNotification(e.uri, e.request); err != nil {
		logger.NotifyEventLog.Warnf("SM Policy Update Notification Failed: %s", err.Error())
		return
	}
	logger.NotifyEventLog.Debugln("SM Policy Update Notification Success")
}

// smPolicyUpdateNotificationPath is appended to the SMF's notification URI when it is not there
// already.
//
// TS 29.512 defines the callback as {notificationUri}/update -- the SMF supplies the base resource
// at policy-create time and advertises it without the suffix, so posting the base returns 404.
//
// This is the one place it is added, for the application-function paths, which reach the sender
// through DispatchSendSMPolicyUpdateNotifyEvent, and for the polled trigger, which calls it
// directly. It is added only when absent, for an SMF that advertises the whole callback.
const smPolicyUpdateNotificationPath = "/update"

// smPolicyUpdateNotificationURI is the callback of the notification URI an SMF supplied. The suffix
// goes on the path: a URI with a query has its query after it.
func smPolicyUpdateNotificationURI(notificationURI string) (string, error) {
	parsed, err := url.Parse(notificationURI)
	if err != nil {
		return "", fmt.Errorf("parsing the notification URI: %w", err)
	}
	parsed.Path = strings.TrimSuffix(parsed.Path, "/")
	parsed.RawPath = strings.TrimSuffix(parsed.RawPath, "/")
	if !strings.HasSuffix(parsed.Path, smPolicyUpdateNotificationPath) {
		parsed = parsed.JoinPath(smPolicyUpdateNotificationPath)
	}

	return parsed.String(), nil
}

// ErrNoAnswer marks a send the SMF never answered: the connection failed, or the request timed out
// before a response came back.
//
// A caller notifying many sessions in turn needs to tell an SMF it cannot reach from a session the
// SMF could not act on. Any HTTP status is an answer, and what it means depends on how long it took:
// the SD-Core SMF answers 500 at once for a session it no longer holds, and 503 either at once or
// only after its own PFCP retries have run out. So the mark says only that there was no answer, and
// the caller weighs the rest.
var ErrNoAnswer = errors.New("the SMF did not answer")

// SendSMPolicyUpdateNotification posts the notification and reports what happened.
//
// The event handler above discards the result, which is right for a caller that has nothing to do
// with a failure. A caller that decides what to record next needs to know: a notification the SMF
// never received must not be treated as delivered, or the sender's idea of what the SMF knows
// drifts from the truth with nothing to correct it.
func SendSMPolicyUpdateNotification(uri string, request *models.SmPolicyNotification) error {
	if uri == "" {
		return errors.New("URI is empty")
	}
	if request == nil {
		return errors.New("request is nil")
	}
	payload, err := json.Marshal(request)
	if err != nil {
		return fmt.Errorf("marshalling the request: %w", err)
	}

	uri, err = smPolicyUpdateNotificationURI(uri)
	if err != nil {
		return err
	}

	requestCtx, cancel := context.WithTimeout(context.Background(), sendSMPolicyUpdateNotifyTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(requestCtx, http.MethodPost, uri, bytes.NewReader(payload))
	if err != nil {
		return fmt.Errorf("building the request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	logger.NotifyEventLog.Infoln("send SM Policy Update Notification to SMF")
	httpResponse, err := sendSMPolicyUpdateNotifyHTTPClient.Do(req)
	if err != nil {
		return fmt.Errorf("%w: sending to %s: %w", ErrNoAnswer, uri, err)
	}
	if httpResponse == nil {
		return errors.New("HTTP response is nil")
	}
	defer func() {
		if resCloseErr := httpResponse.Body.Close(); resCloseErr != nil {
			logger.NotifyEventLog.Errorf("SM Policy Update Notification response body cannot close: %+v", resCloseErr)
		}
	}()

	if httpResponse.StatusCode != http.StatusOK && httpResponse.StatusCode != http.StatusNoContent {
		return fmt.Errorf("SMF answered %s", httpResponse.Status)
	}
	return nil
}
