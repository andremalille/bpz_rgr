/*
 * SPDX-FileCopyrightText: Copyright © 2018 WebGoat authors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
package org.owasp.webgoat.lessons.sqlinjection.introduction;

import static org.hamcrest.CoreMatchers.containsString;
import static org.hamcrest.CoreMatchers.is;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import org.junit.jupiter.api.Test;
import org.owasp.webgoat.container.plugins.LessonTest;
import org.springframework.test.web.servlet.request.MockMvcRequestBuilders;

/**
 * Regression tests for the RGR audit (variant 15, "ін'єкції"), vulnerability #1: tautology-based
 * SQL injection in /SqlInjection/assignment5a (CWE-89), fixed by SqlInjectionLesson5a#injectableQuery
 * binding the last-name value with PreparedStatement. Before the fix, the payload
 * account="Smith'", operator="OR", injection="'1'='1" returned lessonCompleted=true and dumped
 * the whole user_data table (see evidence/v1_sqli_5a_1_or_1_1.json).
 */
public class SqlInjectionLesson5aTest extends LessonTest {

  @Test
  public void knownAccountShouldDisplayData() throws Exception {
    mockMvc
        .perform(
            MockMvcRequestBuilders.post("/SqlInjection/assignment5a")
                .param("account", "Smith")
                .param("operator", "")
                .param("injection", ""))
        .andExpect(status().isOk())
        .andExpect(jsonPath("lessonCompleted", is(false)))
        .andExpect(jsonPath("$.feedback", is(messages.getMessage("assignment.not.solved"))))
        .andExpect(jsonPath("$.output", containsString("<p>USERID, FIRST_NAME")));
  }

  @Test
  public void tautologyInjectionNoLongerDumpsTheTable() throws Exception {
    mockMvc
        .perform(
            MockMvcRequestBuilders.post("/SqlInjection/assignment5a")
                .param("account", "Smith'")
                .param("operator", "OR")
                .param("injection", "'1'='1"))
        .andExpect(status().isOk())
        .andExpect(jsonPath("lessonCompleted", is(false)));
  }

  @Test
  public void malformedQuoteNoLongerCausesASqlSyntaxError() throws Exception {
    // Previously this payload broke the concatenated SQL string and leaked the driver's error
    // message including the full query text. With a bound parameter the quote is just data.
    mockMvc
        .perform(
            MockMvcRequestBuilders.post("/SqlInjection/assignment5a")
                .param("account", "Smith'")
                .param("operator", "OR")
                .param("injection", "'1' = '1'"))
        .andExpect(status().isOk())
        .andExpect(jsonPath("lessonCompleted", is(false)))
        .andExpect(
            jsonPath(
                "$.output",
                org.hamcrest.Matchers.not(containsString("malformed string"))));
  }
}
