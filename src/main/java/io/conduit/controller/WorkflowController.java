package io.conduit.controller;

import io.conduit.dto.WorkflowRequest;
import io.conduit.dto.WorkflowResponse;
import io.conduit.security.CurrentUser;
import io.conduit.service.WorkflowService;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;

// All routes need a valid token (SecurityConfig); the caller's id always comes from
// that token, never from the request.
@RestController
@RequestMapping("/api/workflows")
@RequiredArgsConstructor
public class WorkflowController {

    private final WorkflowService workflowService;

    @PostMapping
    @ResponseStatus(HttpStatus.CREATED)
    public WorkflowResponse create(Authentication auth, @Valid @RequestBody WorkflowRequest request) {
        return workflowService.create(CurrentUser.id(auth), request);
    }

    @GetMapping
    public List<WorkflowResponse> list(Authentication auth) {
        return workflowService.list(CurrentUser.id(auth));
    }

    @GetMapping("/{id}")
    public WorkflowResponse get(Authentication auth, @PathVariable Long id) {
        return workflowService.get(CurrentUser.id(auth), id);
    }

    @PutMapping("/{id}")
    public WorkflowResponse update(Authentication auth, @PathVariable Long id,
                                   @Valid @RequestBody WorkflowRequest request) {
        return workflowService.update(CurrentUser.id(auth), id, request);
    }

    @PostMapping("/{id}/rotate-token")
    public WorkflowResponse rotateToken(Authentication auth, @PathVariable Long id) {
        return workflowService.rotateToken(CurrentUser.id(auth), id);
    }

    @DeleteMapping("/{id}")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void delete(Authentication auth, @PathVariable Long id) {
        workflowService.delete(CurrentUser.id(auth), id);
    }
}
