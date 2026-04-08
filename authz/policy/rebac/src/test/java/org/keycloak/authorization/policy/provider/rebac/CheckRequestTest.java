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

import org.junit.Test;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;

public class CheckRequestTest {

    @Test
    public void testBuilderSetsAllFields() {
        CheckRequest request = CheckRequest.builder()
                .objectType("document")
                .objectId("doc-123")
                .relation("viewer")
                .subjectType("user")
                .subjectId("user-456")
                .subjectRelation("member")
                .build();

        assertEquals("document", request.getObjectType());
        assertEquals("doc-123", request.getObjectId());
        assertEquals("viewer", request.getRelation());
        assertEquals("user", request.getSubjectType());
        assertEquals("user-456", request.getSubjectId());
        assertEquals("member", request.getSubjectRelation());
    }

    @Test
    public void testBuilderWithNullSubjectRelation() {
        CheckRequest request = CheckRequest.builder()
                .objectType("folder")
                .objectId("folder-1")
                .relation("owner")
                .subjectType("user")
                .subjectId("user-1")
                .build();

        assertNull(request.getSubjectRelation());
    }

    @Test
    public void testToString() {
        CheckRequest request = CheckRequest.builder()
                .objectType("document")
                .objectId("doc-123")
                .relation("viewer")
                .subjectType("user")
                .subjectId("user-456")
                .build();

        String str = request.toString();
        assertEquals("CheckRequest{object=document:doc-123, relation=viewer, subject=user:user-456}", str);
    }

    @Test
    public void testToStringWithSubjectRelation() {
        CheckRequest request = CheckRequest.builder()
                .objectType("document")
                .objectId("doc-123")
                .relation("viewer")
                .subjectType("group")
                .subjectId("eng")
                .subjectRelation("member")
                .build();

        String str = request.toString();
        assertEquals("CheckRequest{object=document:doc-123, relation=viewer, subject=group:eng#member}", str);
    }
}
