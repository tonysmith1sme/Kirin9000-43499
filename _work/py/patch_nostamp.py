p = r'E:\Kirin9000-43499\ghostlock-app\src\core\route\select_stack_route.cpp'
s = open(p, encoding='utf-8').read()

old = """            for (size_t i = 0; i < std::size(words); i++) {
                struct pselect_waiter_word *w = &words[i];
                pselect_put_waiter_word(context, words_per_set,
                                        w->word, w->value, w->name);"""

new = """            /* GLK_NO_STAMP bisects the failure: with no stamping at all the
             * pselect only runs (and the requeue/rollback still happens), so a
             * panic here means the trigger rather than the fake objects. */
            if (std::getenv("GLK_NO_STAMP") != nullptr) {
                return;
            }
            for (size_t i = 0; i < std::size(words); i++) {
                struct pselect_waiter_word *w = &words[i];
                pselect_put_waiter_word(context, words_per_set,
                                        w->word, w->value, w->name);"""

assert old in s
s = s.replace(old, new, 1)
open(p, 'w', encoding='utf-8', newline='\n').write(s)
print('GLK_NO_STAMP bisect switch added')
