# File: parser_helper.py
#
# Copyright (c) 2017-2026 Splunk Inc.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software distributed under
# the License is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND,
# either express or implied. See the License for the specific language governing permissions
# and limitations under the License.
import re
from parser import TextIOCParser

import magic
import phantom.app as phantom
from bs4 import BeautifulSoup
from bs4.element import Comment, NavigableString, Tag


MAGIC_FORMATS = [(re.compile("^HTML "), "html"), (re.compile("(ASCII|Unicode) text"), "txt")]


def visible_tags(element):
    if element.parent.name in ["style", "script", "meta"]:
        return False
    if isinstance(element, Comment):
        return False
    return True


def _html_content(html_text):
    try:
        soup = BeautifulSoup(html_text, "html.parser")
        hrefs, srcs, visible_text, prose_text = [], [], [], []
        linked_tags = set()
        for node in soup.descendants:
            in_link = id(node.parent) in linked_tags
            if isinstance(node, Tag):
                if node.name == "a" and node.has_attr("href"):
                    hrefs.append(node["href"])
                    in_link = True
                if in_link:
                    linked_tags.add(id(node))
                if node.has_attr("src"):
                    srcs.append(node["src"])
            elif isinstance(node, NavigableString) and visible_tags(node):
                piece = node.strip()
                visible_text.append(piece)
                # The href owns URL discovery for a link; its label can still contain other IOCs.
                if not in_link:
                    prose_text.append(piece)
        text = " ".join(visible_text)
        url_text = " ".join(prose_text)
    except Exception as e:
        return phantom.APP_ERROR, f"Error parsing html: {e!s}", None, None, ()
    return phantom.APP_SUCCESS, None, text, url_text, hrefs + srcs


def parse_link_contents(base_connector, resp_content):
    """type: (BaseConnector, str) -> bool, str, dict"""
    magic_str = magic.from_buffer(resp_content)
    for regex, file_type in MAGIC_FORMATS:
        if regex.match(magic_str):
            return parse_file(base_connector, resp_content, file_type)
    return phantom.APP_ERROR, "Link is an invalid file type", None


def parse_file(base_connector, file_contents, file_type):
    """type: (BaseConnector, ActionResult, str) -> bool, list"""
    url_text = None
    link_destinations = ()
    if file_type == "html":
        ret_val, msg, raw_text, url_text, link_destinations = _html_content(file_contents)
    elif file_type == "txt":
        ret_val = phantom.APP_SUCCESS
        msg = None
        raw_text = file_contents
    else:
        return phantom.APP_ERROR, "Link is an invalid file type", None

    if phantom.is_fail(ret_val):
        return ret_val, msg, None

    cve = {"cef": "cve", "pattern": r"CVE-\d{4}-\d+", "name": "CVE Artifact"}
    patterns = [*TextIOCParser.BASE_PATTERNS, cve]

    tiocp = TextIOCParser(patterns=patterns)
    try:
        artifacts = tiocp.parse_to_artifacts(
            raw_text, url_text=url_text, link_destinations=link_destinations
        )
    except Exception as e:
        msg = f"Error parsing text: {e!s}"
        return phantom.APP_ERROR, msg, None
    return phantom.APP_SUCCESS, None, artifacts
