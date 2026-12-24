<%@ page contentType="text/html; charset=UTF-8" %>
<%@ page import="java.util.*,
                 org.jivesoftware.openfire.XMPPServer,
                 org.jivesoftware.openfire.user.*,
                org.jivesoftware.openfire.plugin.ContentFilterPlugin,
                 org.jivesoftware.util.*,
                 java.net.URLEncoder,
                 java.nio.charset.StandardCharsets,
                 org.slf4j.LoggerFactory"
%>
<%@ page import="java.util.regex.Pattern"%>

<%@ taglib uri="http://java.sun.com/jsp/jstl/core" prefix="c" %>
<%@ taglib uri="http://java.sun.com/jsp/jstl/fmt" prefix="fmt" %>

<%
    boolean save = request.getParameter("save") != null;
    boolean reset = request.getParameter("reset") !=null;
    boolean success = request.getParameter("success") != null;
    
    //filter options
    boolean patternsEnabled = ParamUtils.getBooleanParameter(request, "patternsenabled");
    String patterns =  ParamUtils.getParameter(request, "patterns");
    String [] filterStatusChecked = ParamUtils.getParameters(request, "filterstatus");
    boolean filterStatusEnabled = filterStatusChecked.length > 0;
    boolean isCaseSensitive = ParamUtils.getBooleanParameter(request, "casesensitive");
 
    //match options
    boolean allowOnMatch = ParamUtils.getBooleanParameter(request, "allowonmatch");
    String [] maskChecked = ParamUtils.getParameters(request, "maskenabled");
    boolean maskEnabled = maskChecked.length > 0;
    String mask =  ParamUtils.getParameter(request, "mask");

    //rejection options
    boolean rejectionNotificationEnabled = ParamUtils.getBooleanParameter(request, "rejectionnotificationenabled");
    String rejectionMsg = ParamUtils.getParameter(request, "rejectionMsg");
  
    //notification options  
    boolean notificationEnabled = ParamUtils.getBooleanParameter(request, "notificationenabled");
    String contactName = ParamUtils.getParameter(request, "contactname");
    List<String> notificationOptions = Arrays.asList(ParamUtils.getParameters(request, "notificationcb"));
    boolean notificationByIMEnabled = notificationOptions.contains("notificationbyim");
    boolean notificationByEmailEnabled = notificationOptions.contains("notificationbyemail");
    boolean includeOriginalEnabled = notificationOptions.contains("notificationincludeoriginal");
    
    //get handle to plugin
    ContentFilterPlugin plugin = (ContentFilterPlugin) XMPPServer.getInstance().getPluginManager().getPluginByName("Content Filter").orElseThrow();

    Map<String, String> errors = new HashMap<String, String>();

    //only accept changes that are submitted from this page. The token is kept in the session, instead of in the 'csrf'
    //cookie: that is replaced by other pages, which would cause changes made here to be refused.
    String csrfToken = (String) session.getAttribute("contentfilter.csrf");
    if (csrfToken == null) {
        csrfToken = StringUtils.randomString(32);
        session.setAttribute("contentfilter.csrf", csrfToken);
    }
    if ((save || reset) && !csrfToken.equals(request.getParameter("csrf"))) {
        LoggerFactory.getLogger(ContentFilterPlugin.class).debug("Content filter: refused to {} settings, as the request from {} has no valid CSRF token", save ? "save" : "reset", request.getRemoteAddr());
        save = false;
        reset = false;
        errors.put("csrf", "csrf");
    }

    //input validation
    if (save) {
    
        if (patterns == null) {
            errors.put("missingPatterns", "missingPatterns");
        } else {
            String[] data = patterns.split(",");
            try {
                for (String aData : data) {
                    Pattern.compile(aData);
                }
            } catch (java.util.regex.PatternSyntaxException e) {
                    errors.put("patternSyntaxException", e.getMessage());
                }
            }
                    
            if (mask == null) {
                errors.put("missingMask", "missingMask");
            }
        
            if (rejectionMsg == null) {
                errors.put("missingRejectionMsg", "missingRejectionMsg");
            }
        
            if (contactName == null) {
            errors.put("missingContactName", "missingContactName");
        } else {
            contactName = contactName.trim().toLowerCase();
            try  {
                User user = UserManager.getInstance().getUser(contactName);
                if (notificationByEmailEnabled) {
                    //verify that the user has an email address
                    if (user.getEmail() == null) {
                        errors.put("userEmailNotConfigured", "userEmailNotConfigured");
                    }
                    //verify that the email server is configured
                    if (!JiveGlobals.getBooleanProperty("mail.configured", false)) {
                        errors.put("mailServerNotConfigured", "mailServerNotConfigured");
                    }
                }
            } catch (UserNotFoundException unfe) {
                errors.put("userNotFound", "userNotFound");
            }
        }
        
        if (!notificationByIMEnabled && !notificationByEmailEnabled) {
            errors.put("notificationFormatNotConfigured", "notificationFormatNotConfigured");
        }
                                
        if (errors.size() == 0) {
            plugin.setPatternsEnabled(patternsEnabled);
            plugin.setPatterns(patterns);
            plugin.setFilterStatusEnabled(filterStatusEnabled);
            plugin.setCaseSensitive(isCaseSensitive);
            plugin.setAllowOnMatch(allowOnMatch);
            plugin.setMaskEnabled(maskEnabled);
            plugin.setMask(mask);
            plugin.setViolationNotificationEnabled(notificationEnabled);
            plugin.setViolationContact(contactName);
            plugin.setViolationNotificationByIMEnabled(notificationByIMEnabled);
            plugin.setViolationNotificationByEmailEnabled(notificationByEmailEnabled);
            plugin.setViolationIncludeOriginalPacketEnabled(includeOriginalEnabled);           
            plugin.setRejectionNotificationEnabled(rejectionNotificationEnabled);
            plugin.setRejectionMessage(rejectionMsg);            
            response.sendRedirect("contentfilter-props-edit-form.jsp?success=true");
            return;
        }
    } else if (reset) {
      plugin.reset();
      response.sendRedirect("contentfilter-props-edit-form.jsp?success=true");
      return;
    } else {
        patterns = plugin.getPatterns();
        mask = plugin.getMask();   
        contactName = plugin.getViolationContact();
        rejectionMsg = plugin.getRejectionMessage();
    }

    if (errors.size() == 0 || errors.containsKey("csrf")) {
        patterns = plugin.getPatterns();
        mask = plugin.getMask();   
        contactName = plugin.getViolationContact();
        rejectionMsg = plugin.getRejectionMessage();
        notificationByIMEnabled = plugin.isViolationNotificationByIMEnabled();
        notificationByEmailEnabled = plugin.isViolationNotificationByEmailEnabled();
        includeOriginalEnabled = plugin.isViolationIncludeOriginalPacketEnabled();
    }
    
    patternsEnabled = plugin.isPatternsEnabled();
    filterStatusEnabled = plugin.isFilterStatusEnabled();
    isCaseSensitive = plugin.isCaseSensitive();
    allowOnMatch = plugin.isAllowOnMatch();
    maskEnabled = plugin.isMaskEnabled();
    notificationEnabled = plugin.isViolationNotificationEnabled();
    rejectionNotificationEnabled = plugin.isRejectionNotificationEnabled();

    // text to be shown on the page, which must be escaped (using c:out) as it can contain characters used in HTML
    pageContext.setAttribute("patterns", patterns);
    pageContext.setAttribute("patternError", errors.get("patternSyntaxException"));
    pageContext.setAttribute("mask", mask);
    pageContext.setAttribute("rejectionMsg", rejectionMsg);
    pageContext.setAttribute("contactName", contactName);
    pageContext.setAttribute("domain", XMPPServer.getInstance().getServerInfo().getXMPPDomain());
    pageContext.setAttribute("csrf", csrfToken);
%>

<html>
    <head>
        <title><fmt:message key="contentfilter.settings.title"/></title>
        <meta name="pageID" content="contentfilter-props-edit-form"/>
    </head>
    <body>

<p>
<fmt:message key="contentfilter.settings.info"/><br>
</p>

<%  if (success) { %>

    <div class="jive-success">
    <table cellpadding="0" cellspacing="0" border="0">
    <tbody>
        <tr>
            <td class="jive-icon"><img src="images/success-16x16.gif" width="16" height="16" border="0" alt=""></td>
            <td class="jive-icon-label"><fmt:message key="contentfilter.settings.saved"/></td>
        </tr>
    </tbody>
    </table>
    </div><br>

<%  } else if (errors.size() > 0) { %>

    <div class="jive-error">
    <table cellpadding="0" cellspacing="0" border="0">
    <tbody>
        <tr>
            <td class="jive-icon"><img src="images/error-16x16.gif" width="16" height="16" border="0" alt=""></td>
            <td class="jive-icon-label"><% if (errors.containsKey("csrf")) { %><fmt:message key="contentfilter.settings.error.csrf"/><% } else { %><fmt:message key="contentfilter.settings.error.save"/><% } %></td>
        </tr>
    </tbody>
    </table>
    </div><br>

<%  } %>

<form action="contentfilter-props-edit-form.jsp" method="post">
<input type="hidden" name="csrf" value="<c:out value="${csrf}"/>">

<fieldset>
    <legend><fmt:message key="contentfilter.settings.filter.title"/></legend>
    <div>
    
    <p>
    <fmt:message key="contentfilter.settings.filter.info"/>
    </p>
    
    <table cellpadding="3" cellspacing="0" border="0" width="100%">
    <tbody>
        <tr>
            <td width="1%">
            <input type="radio" name="patternsenabled" value="false" id="not01"
             <%= ((patternsEnabled) ? "" : "checked") %>>
        </td>
        <td width="99%">
            <label for="not01"><b><fmt:message key="contentfilter.settings.option.disabled"/></b></label> - <fmt:message key="contentfilter.settings.filter.disabled.info"/>
        </td>
    </tr>
    <tr>
        <td width="1%">
            <input type="radio" name="patternsenabled" value="true" id="not02"
             <%= ((patternsEnabled) ? "checked" : "") %>>
        </td>
        <td width="99%">
            <label for="not02"><b><fmt:message key="contentfilter.settings.option.enabled"/></b></label> - <fmt:message key="contentfilter.settings.filter.enabled.info"/>
        </td>
    </tr>
        <tr>
            <td>&nbsp;</td>
            <td align="left"><fmt:message key="contentfilter.settings.patterns"/>&nbsp;</td>
    </tr>
    <tr>
        <td>&nbsp;</td>
        <td>
            <textarea rows="10" cols="100" name="patterns"><c:out value="${patterns}"/></textarea>
                <% if (errors.containsKey("missingPatterns")) { %>
                <span class="jive-error-text">
                    <br><fmt:message key="contentfilter.settings.error.patterns.missing"/>
                </span>
                <% } else if (errors.containsKey("patternSyntaxException")) { %>
                <span class="jive-error-text">
                    <br><fmt:message key="contentfilter.settings.error.patterns.invalid"><fmt:param><c:out value="${patternError}"/></fmt:param></fmt:message>
                </span>
                <% } %>
        </td>
    </tr>
    <tr>
        <td>&nbsp;</td>
        <td><input type="checkbox" name="casesensitive" value="true" <%= isCaseSensitive ? "checked" : "" %>/><fmt:message key="contentfilter.settings.casesensitive"/></td>
    </tr>
    <tr>
        <td>&nbsp;</td>
        <td><input type="checkbox" name="filterstatus" value="filterstatus" <%= filterStatusEnabled ? "checked" : "" %>/><fmt:message key="contentfilter.settings.filterstatus"/></td>
    </tr>
    </tbody>
    </table>
    </div>
</fieldset>

<br><br>

<fieldset>
    <legend><fmt:message key="contentfilter.settings.match.title"/></legend>
    <div>
    
    <p>
    <fmt:message key="contentfilter.settings.match.info"/>
    </p>
    
    <table cellpadding="3" cellspacing="0" border="0" width="100%">
    <tbody>
        <tr>
            <td width="1%">
            <input type="radio" name="allowonmatch" value="false" id="not03"
             <%= ((allowOnMatch) ? "" : "checked") %>>
            </td>
            <td width="99%">
                <label for="not03"><b><fmt:message key="contentfilter.settings.match.reject"/></b></label> - <fmt:message key="contentfilter.settings.match.reject.info"/>
            </td>
        </tr>
        <tr>
            <td width="1%">
            <input type="radio" name="allowonmatch" value="true" id="not04"
             <%= ((allowOnMatch) ? "checked" : "") %>>
            </td>
            <td width="99%">
                <label for="not04"><b><fmt:message key="contentfilter.settings.match.allow"/></b></label> - <fmt:message key="contentfilter.settings.match.allow.info"/>
            </td>
        </tr>
        <tr>
            <td>&nbsp;</td>
            <td align="left"><fmt:message key="contentfilter.settings.mask"/>&nbsp;
            <input type="text" size="100" maxlength="100" name="mask" 
                value="<c:out value="${mask}"/>">
                <% if (errors.containsKey("missingMask")) { %>
                <span class="jive-error-text">
                    <br><fmt:message key="contentfilter.settings.error.mask.missing"/>
                </span>
                <% } %>
            </td>
        </tr>
        <tr>
        <td>&nbsp;</td>
        <td><input type="checkbox" name="maskenabled" value="maskenabled" <%= maskEnabled ? "checked" : "" %>/><fmt:message key="contentfilter.settings.mask.enable"/></td>
    </tr>
    </tbody>
    </table>
    </div>
</fieldset>

<br><br>

<fieldset>
    <legend><fmt:message key="contentfilter.settings.rejection.title"/></legend>
    <div>
    
    <p>
    <fmt:message key="contentfilter.settings.rejection.info"/>
    </p>
    
    <table cellpadding="3" cellspacing="0" border="0" width="100%">
    <tbody>
        <tr>
            <td width="1%">
            <input type="radio" name="rejectionnotificationenabled" value="false" id="not05"
             <%= ((rejectionNotificationEnabled) ? "" : "checked") %>>
            </td>
            <td width="99%">
                <label for="not05"><b><fmt:message key="contentfilter.settings.option.disabled"/></b></label> - <fmt:message key="contentfilter.settings.notification.disabled.info"/>
            </td>
        </tr>
        <tr>
            <td width="1%">
            <input type="radio" name="rejectionnotificationenabled" value="true" id="not06"
             <%= ((rejectionNotificationEnabled) ? "checked" : "") %>>
            </td>
            <td width="99%">
                <label for="not06"><b><fmt:message key="contentfilter.settings.option.enabled"/></b></label> - <fmt:message key="contentfilter.settings.notification.enabled.info"/>
            </td>
        </tr>
         <tr>
            <td>&nbsp;</td>
            <td align="left"><fmt:message key="contentfilter.settings.rejection.message"/>&nbsp;
            <input type="text" size="100" maxlength="100" name="rejectionMsg" 
                value="<c:out value="${rejectionMsg}"/>">
                <% if (errors.containsKey("missingRejectionMsg")) { %>
                <span class="jive-error-text">
                    <br><fmt:message key="contentfilter.settings.error.rejection.message.missing"/>
                </span>
                <% } %>
            </td>
        </tr>
    </tbody>
    </table>
    </div>
</fieldset>

<br><br>

<fieldset>
    <legend><fmt:message key="contentfilter.settings.notification.title"/></legend>
    <div>
    
    <p>
    <fmt:message key="contentfilter.settings.notification.info"/>
    </p>
    
    <table cellpadding="3" cellspacing="0" border="0" width="100%">
    <tbody>
        <tr>
            <td width="1%">
            <input type="radio" name="notificationenabled" value="false" id="not07"
             <%= ((notificationEnabled) ? "" : "checked") %>>
            </td>
            <td width="99%">
                <label for="not07"><b><fmt:message key="contentfilter.settings.option.disabled"/></b></label> - <fmt:message key="contentfilter.settings.notification.disabled.info"/>
            </td>
        </tr>
        <tr>
            <td width="1%">
            <input type="radio" name="notificationenabled" value="true" id="not08"
             <%= ((notificationEnabled) ? "checked" : "") %>>
            </td>
            <td width="99%">
                <label for="not08"><b><fmt:message key="contentfilter.settings.option.enabled"/></b></label> - <fmt:message key="contentfilter.settings.notification.enabled.info"/>
            </td>
        </tr>        
        <tr>
                <td>&nbsp;</td>
            <td align="left"><fmt:message key="contentfilter.settings.notification.username"/>&nbsp;
                <input type="text" size="20" maxlength="100" name="contactname" value="<c:out value="${contactName}"/>">@<c:out value="${domain}"/>
                <% if (errors.containsKey("missingContactName")) { %>
                    <span class="jive-error-text">
                    <br><fmt:message key="contentfilter.settings.error.username.missing"/>
                    </span>
                <% } else if (errors.containsKey("userNotFound")) { %>
                    <span class="jive-error-text">
                    <br><fmt:message key="contentfilter.settings.error.username.unknown"/>
                    </span>
                <% } %>
            </td>
        </tr>
        <tr>
            <td>&nbsp;</td>
            <td>
                <input type="checkbox" name="notificationcb" value="notificationbyim" <%= notificationByIMEnabled ? "checked" : "" %>/><fmt:message key="contentfilter.settings.notification.im"/>
                <input type="checkbox" name="notificationcb" value="notificationbyemail" <%= notificationByEmailEnabled ? "checked" : "" %>/><fmt:message key="contentfilter.settings.notification.email"/>
                <input type="checkbox" name="notificationcb" value="notificationincludeoriginal" <%= includeOriginalEnabled ? "checked" : "" %>/><fmt:message key="contentfilter.settings.notification.include.original"/>
                <% if (errors.containsKey("mailServerNotConfigured")) { %>
                    <span class="jive-error-text">
                    <br><fmt:message key="contentfilter.settings.error.mailserver"><fmt:param value="<a href=\"/system-email.jsp\">"/><fmt:param value="</a>"/></fmt:message>
                    </span>
                <% } else if (errors.containsKey("userEmailNotConfigured")) { %>
                    <span class="jive-error-text">
                    <br><fmt:message key="contentfilter.settings.error.user.email"><fmt:param><a href="/user-properties.jsp?username=<%= URLEncoder.encode(contactName, StandardCharsets.UTF_8) %>"><c:out value="${contactName}"/></a></fmt:param></fmt:message>
                    </span>
                <% } else if (errors.containsKey("notificationFormatNotConfigured")) { %>
                    <span class="jive-error-text">
                    <br><fmt:message key="contentfilter.settings.error.notification.format"/>
                    </span>
                <% } %>
            </td>
        </tr>
    </tbody>
    </table>
    </div>
</fieldset>

<br><br>

<fmt:message key="contentfilter.settings.save" var="saveLabel"/>
<input type="submit" name="save" value="<c:out value="${saveLabel}"/>">
<fmt:message key="contentfilter.settings.reset" var="resetLabel"/>
<input type="submit" name="reset" value="<c:out value="${resetLabel}"/>">
</form>

<br><br>

<em><fmt:message key="contentfilter.settings.reset.info"/></em>
</body>
</html>
