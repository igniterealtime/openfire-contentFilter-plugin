/*
 * Copyright (C) 2026 Ignite Realtime Foundation. All rights reserved.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.jivesoftware.openfire.plugin;

import org.junit.Test;
import org.xmpp.packet.Message;
import org.xmpp.packet.Presence;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

/**
 * Unit tests for {@link ContentFilterPlugin}.
 */
public class ContentFilterPluginTest {

    /**
     * Verifies that notifications sent by the plugin are not filtered, to prevent them from triggering notifications.
     */
    @Test
    public void testViolationNotificationIsNotFilterable() {
        // Setup test fixture.
        Message notification = new ContentFilterPlugin.ViolationNotification();
        notification.setFrom("example.org");

        // Execute system under test.
        boolean result = ContentFilterPlugin.isFilterable(notification, true);

        // Verify result.
        assertFalse("A notification sent by the plugin should not be filtered.", result);
    }

    /**
     * Verifies that a message from an address without a username, such as a server or component, is filtered.
     */
    @Test
    public void testMessageFromDomainIsFilterable() {
        // Setup test fixture.
        Message message = new Message();
        message.setFrom("example.org");

        // Execute system under test.
        boolean result = ContentFilterPlugin.isFilterable(message, false);

        // Verify result.
        assertTrue("A message should be filtered, even when its sender has no username.", result);
    }

    /**
     * Verifies that presence is filtered only when that is enabled.
     */
    @Test
    public void testPresenceIsFilterableOnlyWhenEnabled() {
        // Setup test fixture.
        Presence presence = new Presence();

        // Execute system under test.
        boolean whenEnabled = ContentFilterPlugin.isFilterable(presence, true);
        boolean whenDisabled = ContentFilterPlugin.isFilterable(presence, false);

        // Verify result.
        assertTrue("Presence should be filtered when that is enabled.", whenEnabled);
        assertFalse("Presence should not be filtered when that is disabled.", whenDisabled);
    }


    /**
     * Verifies that a user is described by its username.
     */
    @Test
    public void testDescribeUser() {
        // Setup test fixture.
        Message message = new Message();
        message.setFrom("john@example.org/laptop");

        // Execute system under test.
        String result = ContentFilterPlugin.describeSender(message);

        // Verify result.
        assertEquals("A user should be described by its username.", "john", result);
    }

    /**
     * Verifies that a sender without a username, such as a server, is described by its address.
     */
    @Test
    public void testDescribeSenderWithoutUsername() {
        // Setup test fixture.
        Message message = new Message();
        message.setFrom("example.com");

        // Execute system under test.
        String result = ContentFilterPlugin.describeSender(message);

        // Verify result.
        assertEquals("A sender without a username should be described by its address.", "example.com", result);
    }

    /**
     * Verifies that a missing sender does not cause an error.
     */
    @Test
    public void testDescribeMissingSender() {
        // Setup test fixture.
        Message message = new Message();

        // Execute system under test.
        String result = ContentFilterPlugin.describeSender(message);

        // Verify result.
        assertEquals("A missing sender should be described as such.", "unknown sender", result);
    }
}
