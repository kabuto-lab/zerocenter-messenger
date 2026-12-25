package network.me55.app

import java.security.MessageDigest

/**
 * Key of a chat as the page knows it: `d:<PeerId>` or `g:<group id>`.
 *
 * MainActivity is exported, so a key in an Intent may come from any
 * application. `accept` follows only those of our own notifications.
 */
internal object ChatLink {
    private val DIRECT = Regex("d:[1-9A-HJ-NP-Za-km-z]{32,80}")
    private val GROUP = Regex("g:[0-9a-f]{64}")

    fun isGroup(key: String) = GROUP.matches(key)

    fun parse(key: String?): String? = key?.takeIf { DIRECT.matches(it) || GROUP.matches(it) }

    /** The key, if the Intent brought the pass of our own notifications. */
    fun accept(key: String?, pass: String?, own: String): String? =
        parse(key)?.takeIf {
            own.isNotEmpty() && pass != null &&
                MessageDigest.isEqual(pass.toByteArray(), own.toByteArray())
        }

    /**
     * Opens the chat once the page has loaded its list, for half a minute at
     * most, and not if the user has opened another one meanwhile. The page keeps
     * the unsent text itself. `window.ME55OpenChat(key)` is used when present.
     */
    fun script(key: String): String {
        val safe = requireNotNull(parse(key)) { "invalid chat key" }
        return """(function(key){
  var tries=0,before;
  (function go(){
    try{
      if(typeof window.ME55OpenChat==='function'){window.ME55OpenChat(key);return;}
      if(typeof openChat==='function'&&typeof chatByKey==='function'){
        if(before===undefined)before=state.selected;
        if(state.selected!==before)return;
        if(chatByKey(key)){
          if(state.section==='profile')setSection('chats');
          Promise.resolve(openChat(key)).catch(function(){});
          return;
        }
      }
    }catch(e){return;}
    if(++tries<120)setTimeout(go,250);
  })();
})('$safe');"""
    }
}
