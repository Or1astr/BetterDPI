include $(TOPDIR)/rules.mk

PKG_NAME:=luci-app-netify-stats
PKG_VERSION:=0.6.2
PKG_RELEASE:=1
PKG_LICENSE:=GPL-3.0-only
PKG_LICENSE_FILES:=LICENSE
PKG_MAINTAINER:=Netify Stats contributors
PKG_BUILD_PARALLEL:=1

include $(INCLUDE_DIR)/package.mk

# Header-only JSON and the small BLAKE2b compatibility implementation.
# Both downloads are build inputs only. No network access on service startup.
define Download/betterdpi-json
  FILE:=betterdpi-json-3.11.3.hpp
  URL:=https://raw.githubusercontent.com/nlohmann/json/v3.11.3/single_include/nlohmann
  URL_FILE:=json.hpp
  HASH:=9bea4c8066ef4a1c206b2be5a36302f8926f7fdc6087af5d20b417d0cf103ea6
endef
$(eval $(call Download,betterdpi-json))

define Download/betterdpi-blake
  FILE:=betterdpi-blake2-20190724.tar.gz
  URL:=https://codeload.github.com/BLAKE2/BLAKE2/tar.gz/refs/tags
  URL_FILE:=20190724
  HASH:=7f2c72859d462d604ab3c9b568c03e97b50a4052092205ad18733d254070ddc2
endef
$(eval $(call Download,betterdpi-blake))

define Package/luci-app-netify-stats
  # Only the package manager label changes on the second packaging pass.
  $(if $(and $(filter aarch64_generic,$(ARCH_PACKAGES)),$(filter 1,$(BETTERDPI_COMPAT))),PKGARCH:=aarch64_cortex-a53)
  SECTION:=luci
  CATEGORY:=LuCI
  SUBMENU:=3. Applications
  TITLE:=BetterDPI traffic analysis and upload protection
  DEPENDS:=@(x86_64||aarch64) +netifyd +libstdcpp +libpthread +libsqlite3 +zlib +libopenssl +curl +ca-bundle +luci-base +rpcd +ip-full
endef

define Package/luci-app-netify-stats/description
  A single native service for local traffic accounting and optional upload
  protection. Inline processing additionally requires NFQUEUE kernel support
  and libnetfilter_queue.so.1. No Python interpreter is needed on the router.
endef

define Build/Prepare
	$(INSTALL_DIR) $(PKG_BUILD_DIR)/native/.deps/nlohmann $(PKG_BUILD_DIR)/native/.deps/blake
	$(CP) ./egress_budget.c ./egress_budget.h ./egress_queue.c ./egress_queue.h ./LICENSE $(PKG_BUILD_DIR)/
	$(CP) ./native/*.cpp ./native/*.hpp ./native/build.mk $(PKG_BUILD_DIR)/native/
	$(CP) $(DL_DIR)/betterdpi-json-3.11.3.hpp $(PKG_BUILD_DIR)/native/.deps/nlohmann/json.hpp
	tar -xzf $(DL_DIR)/betterdpi-blake2-20190724.tar.gz --strip-components=2 \
		-C $(PKG_BUILD_DIR)/native/.deps/blake BLAKE2-20190724/ref/blake2.h \
		BLAKE2-20190724/ref/blake2-impl.h BLAKE2-20190724/ref/blake2b-ref.c
endef

define Build/Compile
	+$(MAKE) $(PKG_JOBS) -C $(PKG_BUILD_DIR) -f native/build.mk \
		$(TARGET_CONFIGURE_OPTS) BUILD=out \
		CPPFLAGS="$(TARGET_CPPFLAGS) -DNDEBUG" CFLAGS="$(TARGET_CFLAGS)" \
		CXXFLAGS="$(TARGET_CXXFLAGS) -fexceptions" \
		LDFLAGS="$(TARGET_LDFLAGS) -Wl,--gc-sections,-z,now,-z,relro" all
endef

define Package/luci-app-netify-stats/install
	$(INSTALL_DIR) $(1)/etc/init.d $(1)/usr/sbin $(1)/usr/lib/netify-stats
	$(INSTALL_DIR) $(1)/lib/upgrade/keep.d $(1)/usr/libexec/rpcd $(1)/usr/share/netify-stats
	$(INSTALL_DIR) $(1)/usr/share/licenses/luci-app-netify-stats
	$(INSTALL_DIR) $(1)/usr/share/rpcd/acl.d $(1)/usr/share/luci/menu.d
	$(INSTALL_DIR) $(1)/usr/lib/lua/luci/i18n $(1)/www/luci-static/resources/view/status
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/out/betterdpid $(1)/usr/sbin/betterdpid
	$(INSTALL_BIN) ./packaging/native/netify-stats.init $(1)/etc/init.d/netify-stats
	$(INSTALL_BIN) ./packaging/native/betterdpi-inline.init $(1)/etc/init.d/betterdpi-inline
	$(INSTALL_BIN) ./packaging/native/rpc-stats $(1)/usr/libexec/rpcd/netify-stats
	$(INSTALL_BIN) ./packaging/native/rpc-anti $(1)/usr/libexec/rpcd/betterdpi-anti-pcdn
	$(INSTALL_BIN) ./packaging/native/post-install $(1)/usr/lib/netify-stats/package-post-install
	$(INSTALL_BIN) ./packaging/pre-deinstall $(1)/usr/lib/netify-stats/package-pre-deinstall
	$(INSTALL_DATA) ./packaging/netify-stats.keep $(1)/lib/upgrade/keep.d/netify-stats
	$(INSTALL_DATA) ./rules/community-rules.json ./rules/COMMUNITY-LICENSE ./rules/NEXTDNS-LICENSE $(1)/usr/share/netify-stats/
	$(INSTALL_DATA) ./LICENSE ./native/licenses/JSON-MIT ./native/licenses/BLAKE2-CC0 ./native/licenses/LLVM $(1)/usr/share/licenses/luci-app-netify-stats/
	$(INSTALL_DATA) ./acl.json $(1)/usr/share/rpcd/acl.d/luci-app-netify-stats.json
	$(INSTALL_DATA) ./menu.json $(1)/usr/share/luci/menu.d/luci-app-netify-stats.json
	$(INSTALL_DATA) ./anti-pcdn-acl.json $(1)/usr/share/rpcd/acl.d/luci-app-betterdpi-anti-pcdn.json
	$(INSTALL_DATA) ./anti-pcdn-menu.json $(1)/usr/share/luci/menu.d/luci-app-betterdpi-anti-pcdn.json
	$(INSTALL_DATA) ./netify-stats.js $(1)/www/luci-static/resources/view/status/netify-stats.js
	$(INSTALL_DATA) ./anti-pcdn.js $(1)/www/luci-static/resources/view/status/anti-pcdn.js
	$(INSTALL_DATA) ./i18n/netify-stats.zh-cn.lmo ./i18n/netify-stats.zh-tw.lmo $(1)/usr/lib/lua/luci/i18n/
endef

define Package/luci-app-netify-stats/postinst
#!/bin/sh
[ -n "$$IPKG_INSTROOT" ] && exit 0
exec /usr/lib/netify-stats/package-post-install
endef

define Package/luci-app-netify-stats/prerm
#!/bin/sh
[ -n "$$IPKG_INSTROOT" ] && exit 0
exec /usr/lib/netify-stats/package-pre-deinstall
endef

$(eval $(call BuildPackage,luci-app-netify-stats))
