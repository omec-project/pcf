// Copyright 2019 free5GC.org
//
// SPDX-License-Identifier: Apache-2.0
//

package notifyevent

import (
	"errors"
	"fmt"
	"sync"

	"github.com/omec-project/openapi/v2/models"
	"github.com/omec-project/pcf/logger"
)

// EventHandler defines the interface for handling events
type EventHandler interface {
	HandleEvent(eventName string, data any) error
}

// Dispatcher manages event handlers and dispatching
type Dispatcher struct {
	handlers map[string][]EventHandler
	mu       sync.RWMutex
}

// NewDispatcher creates a new event dispatcher
func NewDispatcher() *Dispatcher {
	return &Dispatcher{
		handlers: make(map[string][]EventHandler),
	}
}

// Register registers an event handler for specific event names
func (d *Dispatcher) Register(handler EventHandler, eventNames ...string) error {
	d.mu.Lock()
	defer d.mu.Unlock()

	for _, eventName := range eventNames {
		d.handlers[eventName] = append(d.handlers[eventName], handler)
	}
	return nil
}

// Dispatch sends an event to all registered handlers
func (d *Dispatcher) Dispatch(eventName string, data any) error {
	d.mu.RLock()
	handlers, exists := d.handlers[eventName]
	d.mu.RUnlock()

	if !exists {
		logger.NotifyEventLog.Errorf("no handlers registered for event: %s", eventName)
		return fmt.Errorf("no handlers registered for event: %s", eventName)
	}

	for _, handler := range handlers {
		if err := handler.HandleEvent(eventName, data); err != nil {
			logger.NotifyEventLog.Errorf("handler error for event %s: %v", eventName, err)
			return fmt.Errorf("handler error for event %s: %w", eventName, err)
		}
	}
	return nil
}

var notifyDispatcher *Dispatcher

func RegisterNotifyDispatcher() error {
	notifyDispatcher = NewDispatcher()
	if err := notifyDispatcher.Register(NotifyListener{}, SendSMpolicyUpdateNotifyEventName); err != nil {
		return err
	}
	return nil
}

// UnregisterNotifyDispatcher undoes RegisterNotifyDispatcher, so that a test which registered the
// process-wide dispatcher to observe a notification does not leave it in place for tests that
// expect notifications to be dropped. Nothing in the service calls it.
func UnregisterNotifyDispatcher() {
	notifyDispatcher = nil
}

// DispatchSendSMPolicyUpdateNotifyEvent sends the notification to the SMF and waits for the answer. It returns an
// error, which is logged here, if the SMF is not known to have the notification.
func DispatchSendSMPolicyUpdateNotifyEvent(uri string, request *models.SmPolicyNotification) error {
	if uri == "" {
		logger.NotifyEventLog.Errorf("DispatchSendSMPolicyUpdateNotifyEvent: empty uri")
		return errors.New("empty uri")
	}
	logger.NotifyEventLog.Debugf("DispatchSendSMPolicyUpdateNotifyEvent uri [%s]", uri)
	if notifyDispatcher == nil {
		logger.NotifyEventLog.Errorf("notifyDispatcher is nil")
		return errors.New("notifyDispatcher is nil")
	}
	// Dispatch logs what it returns.
	return notifyDispatcher.Dispatch(SendSMpolicyUpdateNotifyEventName, SendSMpolicyUpdateNotifyEvent{
		uri:     uri,
		request: request,
	})
}
