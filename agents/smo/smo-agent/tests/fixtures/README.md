<!-- SPDX-FileCopyrightText: 2026 TOSSI Foundation -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

Copies of files of O-RAN SC it/dep (Apache-2.0, commit 8f797d67, branch n-release): the four install scripts the Docker Hub patch changes, and
the default override files the charts are rendered with. The tests apply the patch to them with a real `git`, and render the real charts
with the real override files. They are fixtures: never edit them (the patch must apply to the originals).
