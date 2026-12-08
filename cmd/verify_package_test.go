// Copyright 2026 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package cmd

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"cloud.google.com/go/storage"
	"google.golang.org/api/googleapi"
)

const xmlForbiddenBody = `<?xml version='1.0' encoding='UTF-8'?><Error><Code>AccessDenied</Code><Message>Access denied.</Message><Details>Permission 'storage.objects.get' denied on resource (or it may not exist).</Details></Error>`

func TestShouldFallbackToStandard(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want bool
	}{
		{
			name: "object_not_exist",
			err:  fmt.Errorf("failed to open object: %w", storage.ErrObjectNotExist),
			want: true,
		},
		{
			name: "forbidden",
			err:  fmt.Errorf("failed to open object: %w", &googleapi.Error{Code: http.StatusForbidden, Body: xmlForbiddenBody}),
			want: true,
		},
		{
			name: "unauthorized",
			err:  fmt.Errorf("failed to open object: %w", &googleapi.Error{Code: http.StatusUnauthorized}),
			want: false,
		},
		{
			name: "internal_server_error",
			err:  fmt.Errorf("failed to open object: %w", &googleapi.Error{Code: http.StatusInternalServerError}),
			want: false,
		},
		{
			name: "credential_or_transport_error",
			err:  fmt.Errorf("failed to create storage client: %w", errors.New("could not find default credentials")),
			want: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := shouldFallbackToStandard(tc.err); got != tc.want {
				t.Errorf("shouldFallbackToStandard(%v) = %v, want %v", tc.err, got, tc.want)
			}
		})
	}
}

func TestResolveStandardMetadataError(t *testing.T) {
	notExistErr := fmt.Errorf("failed to open object: %w", storage.ErrObjectNotExist)
	forbiddenErr := fmt.Errorf("failed to open object gs://cloud-aoss-metadata/p/v/buildinfo.zip: %w",
		&googleapi.Error{Code: http.StatusForbidden, Body: xmlForbiddenBody})
	unauthorizedErr := fmt.Errorf("failed to open object gs://cloud-aoss-metadata/p/v/buildinfo.zip: %w",
		&googleapi.Error{Code: http.StatusUnauthorized, Body: `<?xml version='1.0'?><Error><Code>AuthenticationRequired</Code></Error>`})

	tests := []struct {
		name            string
		premiumErr      error
		standardErr     error
		wantNotBuilt    bool
		wantContains    []string
		wantNotContains []string
	}{
		{
			name:         "both_not_found",
			premiumErr:   notExistErr,
			standardErr:  notExistErr,
			wantNotBuilt: true,
		},
		{
			name:         "premium_only_caller_not_built",
			premiumErr:   notExistErr,
			standardErr:  forbiddenErr,
			wantNotBuilt: true,
		},
		{
			name:         "standard_only_caller_not_built",
			premiumErr:   forbiddenErr,
			standardErr:  notExistErr,
			wantNotBuilt: true,
		},
		{
			name:            "both_forbidden",
			premiumErr:      forbiddenErr,
			standardErr:     forbiddenErr,
			wantNotBuilt:    false,
			wantContains:    []string{"HTTP 403", "assuredoss-metadata", "cloud-aoss-metadata", "Application Default Credentials"},
			wantNotContains: []string{"<?xml", "(or it may not exist)"},
		},
		{
			name:            "premium_not_found_standard_unauthorized",
			premiumErr:      notExistErr,
			standardErr:     unauthorizedErr,
			wantNotBuilt:    false,
			wantContains:    []string{"HTTP 401", "Application Default Credentials"},
			wantNotContains: []string{"<?xml", "cloud-aoss-metadata"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			notBuilt, err := resolveStandardMetadataError(tc.premiumErr, tc.standardErr)
			if notBuilt != tc.wantNotBuilt {
				t.Fatalf("resolveStandardMetadataError() notBuilt = %v, want %v (err=%v)", notBuilt, tc.wantNotBuilt, err)
			}
			if tc.wantNotBuilt {
				if err != nil {
					t.Fatalf("resolveStandardMetadataError() unexpected err = %v", err)
				}
				return
			}
			if err == nil {
				t.Fatalf("resolveStandardMetadataError() expected error, got nil")
			}
			msg := err.Error()
			for _, sub := range tc.wantContains {
				if !strings.Contains(msg, sub) {
					t.Errorf("error %q missing expected substring %q", msg, sub)
				}
			}
			for _, sub := range tc.wantNotContains {
				if strings.Contains(msg, sub) {
					t.Errorf("error %q unexpectedly contains %q", msg, sub)
				}
			}
		})
	}
}

func TestFormatMetadataError(t *testing.T) {
	tests := []struct {
		name            string
		err             error
		wantContains    []string
		wantNotContains []string
	}{
		{
			name: "unauthorized_hides_premium_bucket_and_xml",
			err: fmt.Errorf("failed to open object gs://assuredoss-metadata/p/v/metadata.json: %w",
				&googleapi.Error{Code: http.StatusUnauthorized, Body: `<?xml version='1.0'?><Error><Code>AuthenticationRequired</Code></Error>`}),
			wantContains:    []string{"HTTP 401", "Application Default Credentials"},
			wantNotContains: []string{"assuredoss-metadata", "<?xml"},
		},
		{
			name: "server_error_hides_premium_bucket_and_xml",
			err: fmt.Errorf("failed to open object gs://assuredoss-metadata/p/v/metadata.json: %w",
				&googleapi.Error{Code: http.StatusServiceUnavailable, Body: `<?xml version='1.0'?><Error><Code>InternalError</Code></Error>`}),
			wantContains:    []string{"HTTP 503 Service Unavailable"},
			wantNotContains: []string{"assuredoss-metadata", "<?xml"},
		},
		{
			name: "url_error_strips_premium_bucket_url",
			err: fmt.Errorf("failed to open object gs://assuredoss-metadata/p/v/metadata.json: %w",
				&url.Error{Op: "Get", URL: "https://storage.googleapis.com/assuredoss-metadata/p/v/metadata.json", Err: errors.New("oauth2: token expired")}),
			wantContains:    []string{"oauth2: token expired", "Application Default Credentials"},
			wantNotContains: []string{"assuredoss-metadata"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			msg := formatMetadataError(tc.err).Error()
			for _, sub := range tc.wantContains {
				if !strings.Contains(msg, sub) {
					t.Errorf("formatMetadataError() = %q, want substring %q", msg, sub)
				}
			}
			for _, sub := range tc.wantNotContains {
				if strings.Contains(msg, sub) {
					t.Errorf("formatMetadataError() = %q, should not contain %q", msg, sub)
				}
			}
		})
	}
}
