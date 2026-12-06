from pixshare.services import settings_service

ROW = "Photos en maillot de bain"


def page(app, **values):
    with app.app_context():
        s = settings_service.load_settings()
        s.update({"nsfw_auto_moderation": True, **values})
        settings_service.save_settings(s)
    with app.test_request_context():
        from flask import render_template_string
        return render_template_string('{% from "_account_limits.html" import limits_card %}{{ limits_card(limits) }}',
                                      limits=settings_service.limits_table())


def test_default_hides_row(make_app):
    assert ROW not in page(make_app(MODERATION_PENDING_IMAGES=True))


def test_guest_covered_shows_row(make_app):
    html = page(make_app(MODERATION_PENDING_IMAGES=True), nsfw_classes=["FEMALE_BREAST_EXPOSED", "FEMALE_BREAST_COVERED"])
    assert ROW in html
    i = html.index(ROW)
    assert html.index("Peuvent être bloquées", i) < html.index("Acceptées (la nudité", i)


def test_member_covered_too_hides_row(make_app):
    html = page(make_app(MODERATION_PENDING_IMAGES=True), nsfw_classes=["BUTTOCKS_COVERED"],
                nsfw_member_classes=["BUTTOCKS_COVERED"])
    assert ROW not in html


def test_filter_off_hides_row(make_app):
    html = page(make_app(MODERATION_PENDING_IMAGES=True), nsfw_auto_moderation=False, nsfw_classes=["BUTTOCKS_COVERED"])
    assert ROW not in html
