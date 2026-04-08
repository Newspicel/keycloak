/*
 * Copyright 2024 Red Hat, Inc. and/or its affiliates
 * and other contributors as indicated by the @author tags.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.keycloak.authorization.policy.provider.rebac;

import java.io.Closeable;

/**
 * Client interface for communicating with a Zanzibar-style ReBAC backend.
 */
public interface ReBACClient extends Closeable {

    /**
     * Performs a relationship check against the ReBAC backend.
     *
     * @param request the check request
     * @return {@code true} if the relationship exists (permission granted), {@code false} otherwise
     * @throws ReBACException if the backend call fails
     */
    boolean check(CheckRequest request) throws ReBACException;

    /**
     * Validates that the connection to the ReBAC backend is healthy.
     *
     * @throws ReBACException if the connection cannot be established
     */
    void validateConnection() throws ReBACException;
}
