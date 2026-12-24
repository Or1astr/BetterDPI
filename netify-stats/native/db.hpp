#pragma once
#include <sqlite3.h>
#include <cstdint>
#include <stdexcept>
#include <string>
#include <utility>

namespace bdpi {
inline void sql_check(sqlite3* db, int rc) {
    if (rc != SQLITE_OK) throw std::runtime_error(db ? sqlite3_errmsg(db) : sqlite3_errstr(rc));
}
class Statement {
    sqlite3_stmt *s_ = nullptr;
    void check(int rc) {sql_check(sqlite3_db_handle(s_),rc);}
public:
    Statement(sqlite3 *db,const std::string& sql) {
        sql_check(db, sqlite3_prepare_v2(db,sql.c_str(),-1,&s_,nullptr));
    }
    ~Statement() {sqlite3_finalize(s_);}
    Statement(const Statement&)=delete;
    Statement& operator=(const Statement&)=delete;
    Statement(Statement&& other) noexcept : s_(std::exchange(other.s_,nullptr)) {}
    Statement& operator=(Statement&& other) noexcept {
        std::swap(s_,other.s_); return *this;
    }
    sqlite3_stmt *get() const {return s_;}
    Statement& bind(int i,int64_t n) {check(sqlite3_bind_int64(s_,i,n));return *this;}
    Statement& bind(int i,int n) {return bind(i,static_cast<int64_t>(n));}
    Statement& bind(int i,const std::string& text) {
        check(sqlite3_bind_text(s_,i,text.data(),static_cast<int>(text.size()),SQLITE_TRANSIENT));return *this;
    }
    Statement& bind(int i,std::nullptr_t) {check(sqlite3_bind_null(s_,i));return *this;}
    Statement& blob(int i,const std::string& bytes) {
        check(sqlite3_bind_blob(s_,i,bytes.data(),static_cast<int>(bytes.size()),SQLITE_TRANSIENT));return *this;
    }
    bool step() {
        int rc=sqlite3_step(s_);
        if(rc==SQLITE_ROW) return true;
        if(rc==SQLITE_DONE) return false;
        check(rc); return false;
    }
    void reset() {sqlite3_reset(s_);sqlite3_clear_bindings(s_);}
    void run() {
        try {while(step()){}}
        catch(...) {reset();throw;}
        reset();
    }
    std::string text(int i) const {
        auto p=sqlite3_column_text(s_,i);
        return p ? std::string(reinterpret_cast<const char*>(p), sqlite3_column_bytes(s_,i)) : "";
    }
    int64_t i64(int i) const {return sqlite3_column_int64(s_,i);}
    bool null(int i) const {return sqlite3_column_type(s_,i)==SQLITE_NULL;}
};
class Database {
    sqlite3* db_=nullptr;
public:
    explicit Database(const std::string& path, bool readonly=false) {
        int flags=readonly?SQLITE_OPEN_READONLY:(SQLITE_OPEN_READWRITE|SQLITE_OPEN_CREATE);
#ifdef SQLITE_OPEN_NOFOLLOW
        flags|=SQLITE_OPEN_NOFOLLOW;
#endif
        int rc=sqlite3_open_v2(path.c_str(),&db_,flags,nullptr);
        if(rc!=SQLITE_OK) {
            std::string msg=db_ ? sqlite3_errmsg(db_) : sqlite3_errstr(rc);
            sqlite3_close_v2(db_); throw std::runtime_error(msg);
        }
        sqlite3_busy_timeout(db_,readonly ? 10000 : 30000);
    }
    ~Database() {sqlite3_close_v2(db_);}
    Database(const Database&)=delete;
    Database& operator=(const Database&)=delete;
    sqlite3 *get() const {return db_;}
    void exec(const std::string& sql) {sql_check(db_,sqlite3_exec(db_,sql.c_str(),nullptr,nullptr,nullptr));}
    Statement prepare(const std::string& sql) {return Statement(db_,sql);}
    int64_t scalar(const std::string& sql) {auto q=prepare(sql);return q.step()?q.i64(0):0;}
};
} // namespace bdpi
