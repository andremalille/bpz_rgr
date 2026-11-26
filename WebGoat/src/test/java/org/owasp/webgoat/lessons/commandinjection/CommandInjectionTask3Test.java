/*
 * SPDX-FileCopyrightText: Copyright © 2025 WebGoat authors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
package org.owasp.webgoat.lessons.commandinjection;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.owasp.webgoat.container.assignments.AttackResult;
import org.owasp.webgoat.container.users.WebGoatUser;
import org.owasp.webgoat.lessons.commandinjection.CommandInjectionTask3Service.SearchResponse;
import org.springframework.web.server.ResponseStatusException;

class CommandInjectionTask3Test {

  private CommandInjectionTask3Service service;
  private CommandInjectionTask3Search searchController;
  private CommandInjectionTask3Flag flagController;
  private WebGoatUser user;

  @BeforeEach
  void setUp() {
    service =
        new CommandInjectionTask3Service(
            "./target/webgoat-test",
            new CommandInjectionCatService(),
            new CommandExecutionService());
    user = new WebGoatUser("alice", "password");
    var safetyService = new CommandInjectionSafetyService();
    safetyService.acknowledge(user);
    searchController = new CommandInjectionTask3Search(service, safetyService);
    flagController = new CommandInjectionTask3Flag(service);
    service.initialize(user);
  }

  @Test
  void shouldFailWhenTitleMissing() {
    assertThatThrownBy(() -> searchController.search(user, ""))
        .isInstanceOf(ResponseStatusException.class)
        .hasMessageContaining("commandinjection.task3.failure.payload");
  }

  @Test
  void shouldFailWhenFlagMissing() {
    AttackResult result = flagController.submitFlag(user, "");
    assertThat(result.assignmentSolved()).isFalse();
    assertThat(result.getFeedback()).isEqualTo("commandinjection.task3.failure.blank");
  }

  @Test
  void shouldRejectFlagFragment() {
    AttackResult result = flagController.submitFlag(user, "}");

    assertThat(result.assignmentSolved()).isFalse();
  }

  @Test
  void normalSearchStillWorks() {
    SearchResponse response = searchController.search(user, "luna");
    assertThat(response.command()).doesNotContain(";").doesNotContain("&").doesNotContain("|");
  }

  /**
   * Regression test for the RGR audit (variant 15, "ін'єкції"), vulnerability #3: OS command
   * injection in /CommandInjection/task3/search (CWE-78), fixed by
   * CommandInjectionTask3Service#search rejecting any search term outside the
   * [A-Za-z0-9 _.-] allowlist before a shell command is ever built. Before the fix, the payload
   * "cat; cat &lt;flag path&gt;; echo" executed the injected cat command and leaked the user's
   * flag.txt (see evidence/v3_cmdinj_task3.json).
   */
  @Test
  void shellMetacharactersNoLongerReachTheShell() {
    for (String payload : injectionPayloads()) {
      SearchResponse response = searchController.search(user, payload);
      assertThat(response.command()).isEqualTo("<rejected: invalid characters in search term>");
      assertThat(response.stdout()).doesNotContain("flag{");
    }
  }

  private java.util.List<String> injectionPayloads() {
    return java.util.List.of(
        "cat; cat flag.txt; echo",
        "luna images/*; cat flag.txt; #",
        "luna images/* & type flag.txt & rem",
        "luna `cat flag.txt`",
        "luna $(cat flag.txt)");
  }
}
