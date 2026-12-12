package io.conduit.repository;

import io.conduit.entity.Workflow;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.List;
import java.util.Optional;

@Repository
public interface WorkflowRepository extends JpaRepository<Workflow, Long> {
    Optional<Workflow> findByEndpointToken(String endpointToken);

    // Owner-scoped lookups for the /api: "UserId" means the path user.id, so these
    // filter on the user_id column. A workflow of another user is simply not found.
    List<Workflow> findAllByUserIdOrderByIdAsc(Long userId);

    Optional<Workflow> findByIdAndUserId(Long id, Long userId);

    long countByUserId(Long userId);
}
