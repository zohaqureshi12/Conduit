package io.conduit.exception;

public class WorkflowLimitException extends RuntimeException {

    public WorkflowLimitException() {
        super("Workflow limit reached");
    }
}
