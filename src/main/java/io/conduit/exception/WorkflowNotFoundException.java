package io.conduit.exception;

// Used for both "does not exist" and "belongs to someone else", so callers cannot
// probe which workflow ids exist.
public class WorkflowNotFoundException extends RuntimeException {

    public WorkflowNotFoundException() {
        super("Workflow not found");
    }
}
