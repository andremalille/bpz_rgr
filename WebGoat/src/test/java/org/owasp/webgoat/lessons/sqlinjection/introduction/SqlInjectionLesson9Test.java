/*
 * SPDX-FileCopyrightText: Copyright © 2018 WebGoat authors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
package org.owasp.webgoat.lessons.sqlinjection.introduction;

import static org.hamcrest.CoreMatchers.is;
import static org.hamcrest.CoreMatchers.not;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import org.junit.jupiter.api.Test;
import org.owasp.webgoat.container.plugins.LessonTest;
import org.springframework.test.web.servlet.request.MockMvcRequestBuilders;

/**
 * Regression tests for the RGR audit (variant 15, "ін'єкції"), vulnerability #5: second-order
 * SQL injection (stacked UPDATE) in /SqlInjection/attack9 (CWE-89), fixed by
 * SqlInjectionLesson9#injectableQueryIntegrity binding last_name/auth_tan with PreparedStatement.
 * Before the fix, the payload name="Jones", auth_tan="3SL99A' ; UPDATE employees SET
 * salary=99999999 WHERE last_name='Smith' --" raised John Smith's salary to 99999999 and returned
 * lessonCompleted=true (see evidence/v5_sqli_update_salary.json).
 */
public class SqlInjectionLesson9Test extends LessonTest {

  @Test
  public void stackedUpdateInjectionNoLongerChangesSalaries() throws Exception {
    mockMvc
        .perform(
            MockMvcRequestBuilders.post("/SqlInjection/attack9")
                .param("name", "Jones")
                .param(
                    "auth_tan",
                    "3SL99A' ; UPDATE employees SET salary=99999999 WHERE last_name='Smith' --"))
        .andExpect(status().isOk())
        .andExpect(jsonPath("lessonCompleted", is(false)))
        .andExpect(jsonPath("$.output", not(org.hamcrest.Matchers.containsString("99999999"))));
  }

  @Test
  public void classicTautologyNoLongerCompletesTheAssignment() throws Exception {
    mockMvc
        .perform(
            MockMvcRequestBuilders.post("/SqlInjection/attack9")
                .param("name", "Smith")
                .param("auth_tan", "3SL99A' OR '1' = '1'"))
        .andExpect(status().isOk())
        .andExpect(jsonPath("lessonCompleted", is(false)));
  }

  @Test
  public void legitimateCredentialsStillWork() throws Exception {
    mockMvc
        .perform(
            MockMvcRequestBuilders.post("/SqlInjection/attack9")
                .param("name", "Barnett")
                .param("auth_tan", "TA9LL1"))
        .andExpect(status().isOk())
        .andExpect(jsonPath("lessonCompleted", is(false)))
        .andExpect(jsonPath("$.feedback", is(messages.getMessage("sql-injection.9.one"))));
  }
}
