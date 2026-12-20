package io.conduit;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.jdbc.core.JdbcTemplate;

import static org.assertj.core.api.Assertions.assertThat;

@SpringBootTest
class ConduitApplicationTests {

	@Autowired
	private JdbcTemplate jdbc;

	@Test
	void contextLoads() {
	}

	// An environment variable (SPRING_DATASOURCE_URL) beats the test YAML, so it could silently
	// point the tests back at the dev database. This makes that visible.
	@Test
	void testsUseTheTestDatabase() {
		assertThat(jdbc.queryForObject("SELECT current_database()", String.class)).isEqualTo("conduit_test");
	}

}
