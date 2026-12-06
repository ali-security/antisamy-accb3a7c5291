/*
 * Copyright (c) 2007-2011, Arshan Dabirsiaghi, Jason Li
 * 
 * All rights reserved.
 * 
 * Redistribution and use in source and binary forms, with or without modification, are permitted provided that the following conditions are met:
 * 
 * Redistributions of source code must retain the above copyright notice, this list of conditions and the following disclaimer.
 * Redistributions in binary form must reproduce the above copyright notice, this list of conditions and the following disclaimer in the documentation and/or other materials provided with the distribution.
 * Neither the name of OWASP nor the names of its contributors may be used to endorse or promote products derived from this software without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
 * "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
 * LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR
 * A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT OWNER OR
 * CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL,
 * EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO,
 * PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR
 * PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF
 * LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING
 * NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
 * SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */
package org.owasp.validator.html.scan;

import java.util.*;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.owasp.validator.html.Policy;
import org.owasp.validator.html.model.Attribute;
import org.owasp.validator.html.model.Tag;

public class Constants {

    public static final String DEFAULT_ENCODING_ALGORITHM = "UTF-8";
    public static final Tag BASIC_PARAM_TAG_RULE;
    public static List<String> defaultAllowedEmptyTags;
    public static List<String> defaultRequiresClosingTags;
    
    private static final String[] allowedEmptyTags = {
         "br", "hr", "a", "img", "link", "iframe", "script", "object", "applet",
         "frame", "base", "param", "meta", "input", "textarea", "embed",
         "basefont", "col"
        };
    
    private static final String[] requiresClosingTags = {
    	"iframe", "script", "link"
    };

    /*
     * Elements whose content is not parsed as markup by browsers (raw text and escapable raw text
     * elements, plus noscript when scripting is enabled). A browser never puts a comment inside them,
     * so a comment the parser placed there (e.g. after a self-closed "<textarea/>") must not be
     * preserved: its content could close the element and be interpreted as markup (mXSS).
     */
    static final Set<String> RAW_TEXT_ELEMENTS = Collections.unmodifiableSet(new HashSet<String>(Arrays.asList(
        "iframe", "noembed", "noframes", "noscript", "plaintext", "script", "style", "textarea", "title", "xmp"
    )));

    /*
     * Sequences at which browsers end a comment: "-->" and "--!>" anywhere in its text, or ">" and
     * "->" right after the opening "<!--" ("<!-->", "<!--->"). NekoHTML only ends a comment at "-->",
     * so a preserved comment holding any of the others would be closed early by the browser and the
     * rest of its content would be interpreted as markup (mXSS).
     */
    private static final Pattern COMMENT_ENDINGS = Pattern.compile("^-?>|--!?>");

    /*
     * Cuts the text of a preserved comment where a browser would end the comment, so that none of
     * its content can get out of the serialized comment.
     */
    static String truncateAtCommentEnding(String commentText) {
        Matcher matcher = COMMENT_ENDINGS.matcher(commentText);
        return matcher.find() ? commentText.substring(0, matcher.start()) : commentText;
    }

    static {
        Attribute paramNameAttr = new Attribute("name", Arrays.asList(Policy.ANYTHING_REGEXP), Collections.<String>emptyList(), null, null );
        Attribute paramValueAttr = new Attribute("value", Arrays.asList(Policy.ANYTHING_REGEXP), Collections.<String>emptyList(), null, null );

        Map<String, Attribute> attrs = new HashMap<String, Attribute>();
        attrs.put(paramNameAttr.getName().toLowerCase(), paramNameAttr);
        attrs.put(paramValueAttr.getName().toLowerCase(), paramValueAttr);
        BASIC_PARAM_TAG_RULE = new Tag("param", attrs, Policy.ACTION_VALIDATE);

        defaultAllowedEmptyTags = new ArrayList<String>();
        defaultAllowedEmptyTags.addAll(Arrays.asList(allowedEmptyTags));
        
        defaultRequiresClosingTags = new ArrayList<String>();
        defaultRequiresClosingTags.addAll(Arrays.asList(requiresClosingTags));
    }
    
    public static final String DEFAULT_LOCALE_LANG = "en";
    public static final String DEFAULT_LOCALE_LOC = "US";
    
    public static final String big5CharsToEncode = "<>\"'&";
    public static final Set<Integer> big5CharsToEncodeSet = new HashSet<Integer>(){
        {
            for (int i = 0; i <big5CharsToEncode.length(); i++){
                add((int) big5CharsToEncode.charAt(i));
            }
        }
    };

}
