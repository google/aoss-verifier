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
	"testing"

	"cloud.google.com/go/storage"
	"google.golang.org/api/googleapi"
)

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
			err:  fmt.Errorf("failed to open object: %w", &googleapi.Error{Code: http.StatusForbidden}),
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
