package io.conduit.service;

import io.conduit.dto.WorkflowRequest;
import io.conduit.dto.WorkflowResponse;
import io.conduit.entity.User;
import io.conduit.entity.Workflow;
import io.conduit.exception.EmailNotVerifiedException;
import io.conduit.exception.InvalidTokenException;
import io.conduit.exception.UnsafeTargetUrlException;
import io.conduit.exception.WorkflowLimitException;
import io.conduit.exception.WorkflowNotFoundException;
import io.conduit.repository.UserRepository;
import io.conduit.repository.WorkflowRepository;
import io.conduit.security.RandomTokens;
import io.conduit.security.SsrfValidator;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;

// Workflow CRUD for one caller. Every lookup includes the caller's user id, so another
// user's workflow behaves exactly like one that does not exist (404).
// Nothing here is logged: names, URLs, tokens and secrets all stay out of the logs.
@Service
@RequiredArgsConstructor
public class WorkflowService {

    private static final String TRANSFORM_MODE_TEMPLATE = "TEMPLATE";

    private final WorkflowRepository workflowRepository;
    private final UserRepository userRepository;
    private final SsrfValidator ssrfValidator;
    private final WorkflowProperties properties;

    @Transactional(readOnly = true)
    public List<WorkflowResponse> list(Long userId) {
        return workflowRepository.findAllByUserIdOrderByIdAsc(userId).stream()
                .map(WorkflowResponse::from)
                .toList();
    }

    @Transactional(readOnly = true)
    public WorkflowResponse get(Long userId, Long workflowId) {
        return WorkflowResponse.from(findOwned(userId, workflowId));
    }

    @Transactional
    public WorkflowResponse create(Long userId, WorkflowRequest request) {
        // Before the SSRF check, so an unverified account cannot make us do DNS lookups.
        // No lock needed: a verified user never becomes unverified again.
        User caller = userRepository.findById(userId).orElseThrow(InvalidTokenException::new);
        if (caller.getEmailVerifiedAt() == null) {
            throw new EmailNotVerifiedException();
        }

        // The SSRF check can do a DNS lookup, so keep it outside the row lock below.
        requireSafeUrl(request.targetUrl());

        // Lock the user row so two parallel creates are counted one after the other.
        User owner = userRepository.findByIdForUpdate(userId).orElseThrow(InvalidTokenException::new);
        if (workflowRepository.countByUserId(userId) >= properties.maxPerUser()) {
            throw new WorkflowLimitException();
        }

        // Server-controlled fields: owner, endpoint token, transform mode.
        // rate_limit_per_min uses the entity default; timestamps come from Hibernate.
        Workflow workflow = Workflow.builder()
                .user(owner)
                .endpointToken(RandomTokens.generate())
                .transformMode(TRANSFORM_MODE_TEMPLATE)
                .name(request.name())
                .targetUrl(request.targetUrl())
                .targetType(request.targetType())
                .template(emptyToNull(request.template()))
                .webhookSecret(emptyToNull(request.webhookSecret()))
                .isActive(request.isActive() == null || request.isActive())
                .build();
        return WorkflowResponse.from(workflowRepository.saveAndFlush(workflow));
    }

    @Transactional
    public WorkflowResponse update(Long userId, Long workflowId, WorkflowRequest request) {
        Workflow workflow = findOwned(userId, workflowId);
        requireSafeUrl(request.targetUrl());

        workflow.setName(request.name());
        workflow.setTargetUrl(request.targetUrl());
        workflow.setTargetType(request.targetType());
        workflow.setTemplate(emptyToNull(request.template()));
        // null = keep the current value; "" = remove the secret.
        if (request.webhookSecret() != null) {
            workflow.setWebhookSecret(emptyToNull(request.webhookSecret()));
        }
        if (request.isActive() != null) {
            workflow.setIsActive(request.isActive());
        }
        // endpointToken is never changed here: senders already use it in their URLs.
        // saveAndFlush so updated_at in the response is the new value.
        return WorkflowResponse.from(workflowRepository.saveAndFlush(workflow));
    }

    // Replaces the endpoint token, e.g. after it leaked. The old /hooks/{token} URL stops working
    // as soon as this commits, because ingest looks workflows up by token. The rate-limit bucket
    // is keyed by workflow id, so it carries over unchanged.
    @Transactional
    public WorkflowResponse rotateToken(Long userId, Long workflowId) {
        Workflow workflow = findOwned(userId, workflowId);
        workflow.setEndpointToken(RandomTokens.generate());
        return WorkflowResponse.from(workflowRepository.saveAndFlush(workflow));
    }

    @Transactional
    public void delete(Long userId, Long workflowId) {
        // Its execution_logs go too (ON DELETE CASCADE in V1).
        workflowRepository.delete(findOwned(userId, workflowId));
    }

    private Workflow findOwned(Long userId, Long workflowId) {
        return workflowRepository.findByIdAndUserId(workflowId, userId)
                .orElseThrow(WorkflowNotFoundException::new);
    }

    private void requireSafeUrl(String targetUrl) {
        // Checked again at delivery time; this check gives the user an early, clear error.
        if (!ssrfValidator.isSafeUrl(targetUrl)) {
            throw new UnsafeTargetUrlException();
        }
    }

    // The webhook code already treats a blank template or secret as "none"; storing null
    // keeps the database and hasSecret honest about that.
    private static String emptyToNull(String value) {
        return value == null || value.isEmpty() ? null : value;
    }
}
