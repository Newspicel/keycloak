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
package org.keycloak.authorization.policy.provider.rebac.spicedb;

import java.io.File;
import java.util.concurrent.TimeUnit;

import org.keycloak.authorization.policy.provider.rebac.CheckRequest;
import org.keycloak.authorization.policy.provider.rebac.ReBACClient;
import org.keycloak.authorization.policy.provider.rebac.ReBACException;

import com.authzed.api.v1.CheckPermissionRequest;
import com.authzed.api.v1.CheckPermissionResponse;
import com.authzed.api.v1.CheckPermissionResponse.Permissionship;
import com.authzed.api.v1.Consistency;
import com.authzed.api.v1.ObjectReference;
import com.authzed.api.v1.PermissionsServiceGrpc;
import com.authzed.api.v1.SubjectReference;
import io.grpc.ManagedChannel;
import io.grpc.ManagedChannelBuilder;
import io.grpc.Metadata;
import io.grpc.netty.shaded.io.grpc.netty.GrpcSslContexts;
import io.grpc.netty.shaded.io.grpc.netty.NettyChannelBuilder;
import io.grpc.stub.MetadataUtils;

/**
 * {@link ReBACClient} implementation backed by SpiceDB via gRPC.
 */
public class SpiceDBReBACClient implements ReBACClient {

    private static final Metadata.Key<String> AUTHORIZATION_KEY =
            Metadata.Key.of("authorization", Metadata.ASCII_STRING_MARSHALLER);

    private final ManagedChannel channel;
    private final PermissionsServiceGrpc.PermissionsServiceBlockingStub permissionsService;
    private final long deadlineMs;

    public SpiceDBReBACClient(String target, String token, boolean tlsEnabled, String tlsCertPath, long deadlineMs) {
        this.deadlineMs = deadlineMs;

        try {
            ManagedChannelBuilder<?> channelBuilder;

            if (tlsEnabled) {
                NettyChannelBuilder nettyBuilder = NettyChannelBuilder.forTarget(target);
                if (tlsCertPath != null && !tlsCertPath.isEmpty()) {
                    nettyBuilder.sslContext(
                            GrpcSslContexts.forClient()
                                    .trustManager(new File(tlsCertPath))
                                    .build());
                } else {
                    nettyBuilder.useTransportSecurity();
                }
                channelBuilder = nettyBuilder;
            } else {
                channelBuilder = ManagedChannelBuilder.forTarget(target).usePlaintext();
            }

            this.channel = channelBuilder.build();

            Metadata metadata = new Metadata();
            metadata.put(AUTHORIZATION_KEY, "Bearer " + token);

            this.permissionsService = PermissionsServiceGrpc.newBlockingStub(channel)
                    .withInterceptors(MetadataUtils.newAttachHeadersInterceptor(metadata));
        } catch (Exception e) {
            throw new ReBACException("Failed to initialize SpiceDB client", e, false);
        }
    }

    @Override
    public boolean check(CheckRequest request) throws ReBACException {
        try {
            ObjectReference resource = ObjectReference.newBuilder()
                    .setObjectType(request.getObjectType())
                    .setObjectId(request.getObjectId())
                    .build();

            SubjectReference.Builder subjectBuilder = SubjectReference.newBuilder()
                    .setObject(ObjectReference.newBuilder()
                            .setObjectType(request.getSubjectType())
                            .setObjectId(request.getSubjectId())
                            .build());

            if (request.getSubjectRelation() != null && !request.getSubjectRelation().isEmpty()) {
                subjectBuilder.setOptionalRelation(request.getSubjectRelation());
            }

            CheckPermissionRequest checkRequest = CheckPermissionRequest.newBuilder()
                    .setConsistency(Consistency.newBuilder()
                            .setFullyConsistent(true)
                            .build())
                    .setResource(resource)
                    .setPermission(request.getRelation())
                    .setSubject(subjectBuilder.build())
                    .build();

            CheckPermissionResponse response = permissionsService
                    .withDeadlineAfter(deadlineMs, TimeUnit.MILLISECONDS)
                    .checkPermission(checkRequest);

            return response.getPermissionship() == Permissionship.PERMISSIONSHIP_HAS_PERMISSION;
        } catch (Exception e) {
            throw new ReBACException("SpiceDB check failed: " + e.getMessage(), e, true);
        }
    }

    @Override
    public void validateConnection() throws ReBACException {
        try {
            // Perform a simple check to validate the connection is healthy.
            // SpiceDB does not have a dedicated health check in the permissions API,
            // so we use a no-op check that will fail fast if the connection is bad.
            ObjectReference resource = ObjectReference.newBuilder()
                    .setObjectType("__keycloak_health_check__")
                    .setObjectId("__ping__")
                    .build();
            SubjectReference subject = SubjectReference.newBuilder()
                    .setObject(resource)
                    .build();
            CheckPermissionRequest healthCheck = CheckPermissionRequest.newBuilder()
                    .setConsistency(Consistency.newBuilder().setFullyConsistent(true).build())
                    .setResource(resource)
                    .setPermission("__ping__")
                    .setSubject(subject)
                    .build();

            permissionsService
                    .withDeadlineAfter(deadlineMs, TimeUnit.MILLISECONDS)
                    .checkPermission(healthCheck);
        } catch (io.grpc.StatusRuntimeException e) {
            // FAILED_PRECONDITION or NOT_FOUND is expected — it means the server is reachable
            io.grpc.Status.Code code = e.getStatus().getCode();
            if (code == io.grpc.Status.Code.UNAVAILABLE || code == io.grpc.Status.Code.DEADLINE_EXCEEDED) {
                throw new ReBACException("SpiceDB connection validation failed: " + e.getMessage(), e, false);
            }
            // Other errors (e.g., INVALID_ARGUMENT) mean the server is reachable
        } catch (Exception e) {
            throw new ReBACException("SpiceDB connection validation failed: " + e.getMessage(), e, false);
        }
    }

    @Override
    public void close() {
        if (channel != null && !channel.isShutdown()) {
            channel.shutdown();
            try {
                if (!channel.awaitTermination(5, TimeUnit.SECONDS)) {
                    channel.shutdownNow();
                }
            } catch (InterruptedException e) {
                channel.shutdownNow();
                Thread.currentThread().interrupt();
            }
        }
    }
}
